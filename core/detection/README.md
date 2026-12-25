# core/detection

This package is the in-agent behavioural detector, a Go port of the Python
pipeline in `detection/`. Telemetry events go in. A decision per event comes
out: nothing, alert or isolate, each with a class and an explanation.

| File | Mirrors | Does |
|---|---|---|
| `features.go` | `detection/dataset/features.py` | turns an event into a token; counts events in windows per Pod UID for the envelope |
| `gru.go` | `detection/model/seqmodel.py` | the sequence model: loads `model.json`, scores how surprising each event is after the Pod's earlier ones |
| `severity.go` | `detection/model/model.py` | adds surprises and rule hits up to a severity per Pod UID, decides to alert or isolate |
| `detector.go` | `rules.py`, `envelope.py` in `detection/model` | rules, benign envelope, loading, the engine |
| `respond.go` | – | logs decisions and, in enforce mode, isolates Pods through `isolator.Isolator` (once per Pod UID, off the event loop) |

## Decisions

Every event changes its Pod's **severity** as it arrives. An unusual event raises
it by how unusual it is, at most 8. A rule hit adds 4 (weak rules) or 8 (strong
rules), once per rise. A normal event lowers it by at most 0.1, and all
normal events together by at most 1 per second.

- **Alert:** a new rule hit, one very unusual event (`tau_event`), severity ≥
  `tau_alert`, or envelope score ≥ `tau_anomaly`.
- **Isolate:** severity ≥ `tau_isolate` **and** at least one rule hit since it was
  last 0. Unusual behaviour alone never isolates.

Apart from that limit per second, time plays no part: an attack of 10 ms and the same attack spread over minutes
reach the same severity. A Pod without events for ten minutes is forgotten, and
starts again at 0. Only the envelope uses time windows, and it only alerts.

## Parity with Python

The fixture in `testdata/` is generated from the Python code. It is kept out of
git, like the tests.

```bash
detection/model/.venv/bin/python detection/model/make_go_fixture.py
go test ./core/detection/
```

The tests compare every event's surprise and severity (to 1e-9), window features
(to 1e-6), rule hits, alerts, isolations and explanations. After any change to
features, tokens, rules, the envelope or the policy, regenerate the fixture and
change Go to match. `Load` refuses a policy whose feature list differs from
`FeatureColumns`, and a model whose weights have the wrong shape.

## Performance

Scoring an event takes about 0.02 ms (M-series laptop), at a constant cost per
event. The model takes 0.3 MiB, and each active Pod adds 15 to 40 KiB. See
[the benchmark](../../detection/BENCHMARK.md).

## Running it in the agent

The agent reads these environment variables (see
`k8s/hydranet-webhook/02-daemonset-service.yaml`):

| Variable | Default | Meaning |
|---|---|---|
| `DETECTION_MODEL_DIR` | empty (off) | folder with `model.json` (or `model.json.gz`), `policy.json`, `envelope.json`, `baseline.json` |
| `DETECTION_APPS_DIR` | empty | fine-tuned models: one such folder per namespace, named after it. Other namespaces use `DETECTION_MODEL_DIR` |
| `DETECTION_MODE` | `observe` | `observe` logs decisions; `enforce` also isolates Pods |
| `DETECTION_LATENESS` | `1s` | envelope only: how long to wait for late events before closing a window |
| `DETECTION_LOG` | alerts | `all` logs every decision |

To ship a trained model:

```bash
cd detection/model/artifacts/lab
gzip -kf model.json
kubectl -n hydranet-system create configmap hydranet-detection-model \
  --from-file=model.json.gz --from-file=policy.json --from-file=envelope.json \
  --from-file=baseline.json --dry-run=client -o yaml | kubectl replace -f -
kubectl -n hydranet-system set env ds/hydranet-agent DETECTION_MODEL_DIR=/etc/hydranet/model
```

Use `kubectl create -f -` instead of `replace` the first time. Avoid `apply`: it
copies the file into an annotation, which has a smaller size limit.

To add a model fine-tuned for one namespace (`detection/FINE-TUNING-PLAN.md`), create a
second ConfigMap the same way, here `hydranet-model-wordpress` from
`artifacts/wordpress`, and mount it under the namespace's name:

```bash
kubectl -n hydranet-system patch ds hydranet-agent --patch '
spec:
  template:
    spec:
      containers:
        - name: hydranet
          env: [{name: DETECTION_APPS_DIR, value: /etc/hydranet/apps}]
          volumeMounts: [{name: detection-apps, mountPath: /etc/hydranet/apps, readOnly: true}]
      volumes:
        - name: detection-apps
          projected:
            sources:
              - configMap:
                  name: hydranet-model-wordpress
                  items:
                    - {key: model.json.gz, path: hydranet-wordpress/model.json.gz}
                    - {key: policy.json, path: hydranet-wordpress/policy.json}
                    - {key: envelope.json, path: hydranet-wordpress/envelope.json}
                    - {key: baseline.json, path: hydranet-wordpress/baseline.json}
'
```

The patch replaces the list of sources, so list every application in it. The agent
does not start if a model is incomplete.

Keep `observe` until the evaluation report and an observe period on real traffic
show an acceptable false-isolation rate.

## Differences from the offline pipeline

- **Runtime appears late.** A Pod's runtime is known from its first recognised
  init-tree binary. Until then the shell rule cannot fire; offline, the whole run
  uses the runtime.
- **The process tree resets.** It is built from execs the agent has seen. A
  process started before the agent has depth 0, and so do its existing children.
- **Events are scored in arrival order.** Offline they are sorted by time. About 5%
  arrive slightly late; on recorded live traffic this hardly changed the
  severity. The envelope drops events whose window has closed and counts them in
  `Windower.Late`.
