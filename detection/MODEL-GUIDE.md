# HydraNet detection model: guide

How to run, integrate and extend the detector.

- How the model works, its results and limits: [model/README.md](model/README.md)
- How it runs in the agent: [../core/detection/README.md](../core/detection/README.md)
- How well and how fast it detects, and its memory use: [BENCHMARK.md](BENCHMARK.md)
- How the dataset is built: [dataset/README.md](dataset/README.md)
- How it should reach new workloads: [FINE-TUNING-PLAN.md](FINE-TUNING-PLAN.md)

---

## 1. Overview

HydraNet's isolator can cut a Pod off the network with Cilium policies. The
detector decides when that is warranted. It scores every Tetragon event as it
arrives and keeps a running **severity** per Pod. Three layers look at the events:

1. **Rules** for known suspicious actions. They name the attack.
2. **A sequence model**, a small GRU that learned from benign traffic which event
   follows which. It scores how unusual each event is.
3. **A benign envelope**, the highest counts per 5 s each workload showed in
   benign traffic.

Any layer can raise an **alert**. Rules and unusual events raise the severity.
**Isolation** needs a high severity and at least one rule hit.

Python builds the dataset and trains. Go runs the same logic in the agent.

## 2. Design decisions

- **Sequences, not counts.** The same actions can be normal or an attack
  depending on what came before. Counts per window lose that order.
- **Benign data only.** We can never collect a customer's attacks. A model of
  normal behaviour can be trained, and later fine-tuned, without them. The
  price: the model says "unusual", not which attack.
- **No rule isolates alone.** Cloud SDKs read the metadata endpoint, monitoring
  agents load BPF programs, and some images write start-up files or run helpers
  from `/tmp`. These rules alert.
- **Severity, not duration.** Most attack steps take well under a second. An
  earlier version isolated only after 5 s of abnormal behaviour, and so isolated
  none of 51 real attack runs.
- **Isolation needs two layers to agree.** A first start of PostgreSQL or an
  operator's debug session is very unusual too. Without a rule hit it only alerts.
- **Normal events lower the severity slowly.** Otherwise a busy Pod's traffic would
  hide the attack events in between. A limit per second keeps this true at high
  event rates.
- **State per Pod UID.** A StatefulSet reuses Pod names. A new Pod must not
  inherit the history, or the isolation, of the old one.
- **Observe first.** The agent logs decisions by default and isolates only with
  `DETECTION_MODE=enforce`.

## 3. Inputs

The agent feeds the detector a stream of `telemetry.Event`. The detector derives:

- **A token** per event, `type:detail:origin`, for the sequence model. The detail is the
  binary name, file category and access, destination class, or kernel function.
  The origin is `app` (the container's own process tree), `probe` or `ext` (for
  example `kubectl exec`).
- **52 features** (`FeatureColumns` in `core/detection/features.go`), mostly
  counts, per 5 s window. Only the envelope uses them.

Artifacts in `DETECTION_MODEL_DIR`:

| File | Contents |
|---|---|
| `model.json` or `model.json.gz` | GRU weights, vocabulary, token frequencies |
| `policy.json` | severity settings (`surprise_floor`, `event_cap`, `decay`, `decay_per_second`), thresholds (`tau_event`, `tau_alert`, `tau_isolate`, `tau_anomaly`), feature order, window settings |
| `envelope.json` | highest benign value per workload and feature |
| `baseline.json` | binaries, paths and destinations seen per workload, for the novelty features |

## 4. Integration

`cmd/main.go` depends on the `detection.Detector` interface:

```go
engine, err := detection.Load(cfg.ModelDir, cfg.Lateness)

for _, d := range detector.Observe(event) { responder.Handle(d) }   // every event
for _, d := range detector.Tick(time.Now()) { responder.Handle(d) } // every 2 s
```

`Observe` returns the decision on the event, and envelope decisions for windows it
closes. `Tick` closes windows when events stop arriving and forgets idle Pods,
except for their runtime and start time.

`Responder` logs every alert. In enforce mode it isolates a Pod once per UID,
tries up to three times, and refuses if another Pod has taken the name.

## 5. Output

One JSON line per alert, prefixed `detection:`:

```json
{
  "namespace": "hydranet-lab", "pod": "backend-xxxx", "pod_uid": "…", "workload": "backend",
  "time": "2026-12-12T07:52:10.204Z",
  "surprise": 9.8,
  "severity": 13.8,
  "class": "rce_shell",
  "rule_hits": ["exec_from_temp"],
  "alert": true,
  "isolate": false,
  "explanation": "rules: exec_from_temp | sequence: process_exec:sh:app (7.6), process_exec:x:app (9.8); severity=13.8"
}
```

`class` is the rule's attack class, else `anomaly`. Envelope alerts carry
`anomaly_score` instead of a severity, and `time` is the end of their window.

**Timing.** Alerts and isolation are decided on the event that crosses the
threshold, with no waiting. Envelope alerts come 1–2 s later.

## 6. Operating it

Watch decisions:

```bash
kubectl -n hydranet-system logs ds/hydranet-agent -c hydranet | grep detection:
```

Rebuild the dataset and retrain:

```bash
(cd detection/dataset && .venv/bin/python build_dataset.py --splits data/splits-lab.json)
(cd detection/model && ./run.sh)   # -> artifacts/lab, report in artifacts/lab/report/report.md
```

Add an authorised attack run and retrain: `lab/attack/retrain_from_run.sh`, see
`lab/attack/HOW-TO-add-classes.md`. Attack runs are used to measure, not to train.

Deploy: see `core/detection/README.md`. The agent image and the artifacts must
match. An agent built before the sequence model cannot load `model.json`.

Pitfalls:

- A change to features or tokens must be made in both `features.py` and
  `features.go`. Then regenerate the Go fixture and rerun the tests.
- In a run log, `match: {}` counts as empty and skips labelling. Use
  `{"descendants": true}`.

## 7. What is missing before enforce mode

- More attacks recorded inside real application Pods, including new ones that did
  not guide the design.
- Enough benign Pod-hours to bound the false-isolation rate.
- An observe period with this version in a cluster. It has been replayed on
  recorded live traffic, not deployed.
- A way to undo an isolation, and alert delivery beyond logs.
