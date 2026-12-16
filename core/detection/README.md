# core/detection

This package is the in-agent behavioural detector, a Go port of the Python
pipeline in `detection/`. Telemetry events go in; per-Pod window decisions
(nothing, alert or isolate) come out, each with a class and an explanation.

| File | Mirrors | Does |
|---|---|---|
| `features.go` | `detection/dataset/features.py` | sliding 10 s / 5 s windows per Pod, 50 features, novelty against `baseline.json` |
| `lgbm.go` | LightGBM | reads the text model, predicts class probabilities, attributes the score along each tree's path |
| `detector.go` | `detection/model/rules.py`, `envelope.py`, `model.decide` | rules, benign envelope, thresholds, 2-window confirmation |
| `respond.go` | – | logs decisions and, in enforce mode, isolates Pods through `isolator.Isolator` (once per Pod, off the event loop) |

## Parity with Python

The tests in `testdata/` are generated from the Python code:

```bash
cd detection/model && .venv/bin/python make_go_fixture.py
go test ./core/detection/
```

They check two things:

- **Windows:** every window feature matches `features.py` for a synthetic
  event stream (to 1e-6).
- **Scores:** LightGBM probabilities match to 1e-9, and envelope scores,
  rule hits, alerts and classes match `decide()`.

After any change to features, rules, the envelope or the policy, regenerate
the fixture and change Go to match. `Load` refuses a model whose feature
list differs from `FeatureColumns`.

Explanations differ slightly by design:

- Python's report uses LightGBM's SHAP values.
- The agent uses path attribution (Saabas), which is cheaper.

Both name the features that pushed the score up.

## Performance

`go test -bench Decide ./core/detection/` measures one full decision (model,
rules, envelope and explanation) at about 35 µs, using the fixture's 2,400
trees on an M-series laptop. The target is under 1 ms.

## Running it in the agent

The agent reads these environment variables (see
`k8s/hydranet-webhook/02-daemonset-service.yaml`):

| Variable | Default | Meaning |
|---|---|---|
| `DETECTION_MODEL_DIR` | empty (off) | folder with `model.txt` (or `model.txt.gz`), `policy.json`, `envelope.json`, `baseline.json` |
| `DETECTION_MODE` | `observe` | `observe` logs decisions; `enforce` also isolates Pods |
| `DETECTION_LATENESS` | `2s` | how long to wait for late events before closing a window |
| `DETECTION_LOG` | alerts | `all` logs every window |

Decision latency is the window length plus `DETECTION_LATENESS`: a window
is decided about 2 s after it ends.

To ship a trained model:

```bash
cd detection/model/artifacts/lab
gzip -kf model.txt
kubectl -n hydranet-system create configmap hydranet-detection-model \
  --from-file=model.txt.gz --from-file=policy.json --from-file=envelope.json \
  --from-file=baseline.json --dry-run=client -o yaml | kubectl apply -f -
kubectl -n hydranet-system set env ds/hydranet-agent DETECTION_MODEL_DIR=/etc/hydranet/model
```

A benign-only policy (`train.py --benign-only`) has no `model.txt`: leave
it out of the ConfigMap. The agent then runs rules and the envelope only.

A ConfigMap holds at most 1 MiB. If the gzipped model is bigger, mount the
artifacts from a volume or bake them into the image.

Keep `observe` until the evaluation report and an observe period on real
traffic show an acceptable false-isolation rate. Only then switch to
`enforce`.

## Differences from the offline pipeline

- **Runtime appears late.** A Pod's runtime is known from its first
  recognised init-tree binary. Windows before that point use `rt_other`;
  offline, the whole run uses the runtime.
- **The process tree resets.** It is built from execs the agent has seen. A
  process started before the agent has depth 0, and so do its existing
  children.
- **Late events are dropped.** Events that arrive after their window closed
  are counted in `Windower.Late`.
