# HydraNet Detection Model — Complete Guide

Written for: whoever runs, integrates or extends HydraNet's attack-detection model
(engineers and operators of this repo). Status as of 2026-12-12. Nothing in this
work is committed yet.

This document covers, end to end: what was built and why, what files changed,
how to use the model, every input and output, where it is called, and exactly
what isolation is and isn't wired in.

---

## 1. What this is, in one paragraph

HydraNet already had an **isolator**: given a Pod judged malicious, it cuts the
Pod off the network with Cilium policies. What it lacked was the thing that
*decides* a Pod is malicious. This work is that decider: a pipeline that turns
kernel telemetry (via Tetragon) into per-Pod time windows of behaviour, and a
detector that, for each window, (a) runs hand-written rules, (b) scores it with
a LightGBM classifier, and (c) checks it against a per-workload "normal"
envelope — then emits an **alert** and/or **isolate** decision. It runs inside
the agent in Go; the Python side is for building the dataset and training.

The detector distinguishes legitimate backend activity from an attacker and
**classifies the attack type** across six classes.

---

## 2. Why it is built this way (reasoning)

- **Three detectors, not one.** A single ML model is brittle and unexplainable.
  Instead: **rules** catch unambiguous actions with high confidence and give a
  named reason; the **model** generalises across fuzzy multi-feature patterns;
  the **envelope** (per-workload maxima of behavioural features) catches
  "this workload has never behaved like this" even for attacks the model never
  saw. An anomaly alone only *alerts*, never isolates — novelty is not proof.
- **Windows, not single events.** Attacks are patterns over time (a shell, then
  a secret read, then an outbound connection). 10 s windows every 5 s per Pod
  capture that; a single syscall does not.
- **Per-workload novelty baseline.** "A shell in the Postgres Pod" matters more
  than in a debug Pod. Features are compared against each workload's own history.
- **Two thresholds + confirmation.** `alert` is cheap (one window). `isolate`
  is expensive and hard to reverse, so it needs either an isolate-class **rule**
  or the model over the isolate threshold in **two consecutive windows**.
- **Observe before enforce.** The model ships in observe mode (logs only). It
  flips to enforce (actually isolates) only after the false-alarm and
  false-isolation rates are proven on enough data — they are not yet.
- **Attack data provenance.** The benign data, the whole pipeline and the public
  dataset importers were built here. Attack telemetry came from authorised,
  non-destructive actions driven by third-party tools (Falco event-generator;
  Atomic Red Team) or a plain HTTP beacon — no exploit code was authored.

---

## 3. What was built / changed

### Go (runs inside the agent) — `core/detection/`
- **lgbm.go** — LightGBM text-model loader (also `.gz`), `Predict` (softmax),
  `Contributions` (Saabas per-feature attribution for explanations).
- **features.go** — the 52-feature extractor and the `Windower` (10 s / 5 s).
  Mirrors `detection/dataset/features.py` exactly (parity-tested).
- **detector.go** — `Rules`, `Policy`, `Envelope`, `Decision`, `Load`, and the
  `Observe` / `Tick` / `Decide` methods.
- **respond.go** — `Responder`: logs every decision; in enforce mode isolates.
- **detector_test.go / respond_test.go** — parity + behaviour tests.
- **testdata/** — Python-generated fixture the Go tests check against.

### Existing Go files changed
- **cmd/main.go** — loads the detector, feeds it every event, flushes on a timer.
- **core/config/config.go** — the `DetectionConfig` and its env vars.
- **Dockerfile** + new **.dockerignore** — lean build (was copying telemetry).

### Python (dataset + training) — `detection/dataset/` and `detection/model/`
- dataset: `collect.py`, `label.py`, `labeller.py`, `features.py`,
  `build_dataset.py`, `quality.py`, `importers/` (LID-DS 2021, ADFA-LD).
- model: `rules.py`, `envelope.py`, `model.py`, `train.py`, `evaluate.py`,
  `make_go_fixture.py`, `run.sh`.
- **n_traversal** feature added to both `features.py` and `features.go`.
- **`_dedupe_attack_pods`** added to `build_dataset.py` (prevents split leakage).

### Attack-run tooling — `lab/attack/`
- `run_eventgen.py` + `actions.json` (drives Falco event-generator),
  `HOW-TO-add-classes.md`, `templates/your-runs.jsonl`, `retrain_from_run.sh`.

### Cluster
- Tetragon policies: `k8s/tetragon/hydranet-tracing-policies.yaml`.
- Agent DaemonSet mounts the model ConfigMap; env sets the mode.

---

## 4. The model's inputs

### 4.1 Runtime input (what the agent feeds it)
A **stream of telemetry events** (`telemetry.Event`, from Tetragon), one per
syscall/exec/file/network/exit of interest. The detector buffers them into
per-Pod windows; you never hand it a feature vector directly. Relevant event
fields: `EventType`, `Binary`, `Arguments`, `FilePath`, `FileAccess`,
`InInitTree`, `MaybeExecProbe`, `SetuidBinary`, `EUID`, `Function`, `DstIP/Port`,
`DestClass`, `PodName`, `PodNamespace`, `WorkloadName`, `ContainerStart`, `Ts`.

### 4.2 The 52 features per window (model input vector)
Counts unless noted. Order is fixed (`FeatureColumns`):

```
n_events n_exec n_exit n_file n_file_write n_connect n_accept n_priv
n_ns_ops n_ptrace n_memfd n_kernel_ops
n_distinct_binaries n_exec_outside_init n_exec_probe n_shell_exec
n_shell_from_app n_exec_by_shell n_network_tool_exec n_exec_from_temp
n_exec_outside_system_dirs n_exec_root n_setuid_exec max_depth n_traversal
n_secret_access n_secret_access_by_shell n_account_access n_history_access
n_persistence_write n_web_or_code_write n_distinct_paths
n_dst_world n_dst_cluster n_dst_metadata n_dst_private n_dst_link_local
n_distinct_dst_ips n_distinct_dst_ports n_connect_outside_init
n_novel_bin n_novel_pair n_novel_path n_novel_dest frac_novel
min_since_start_s in_startup
rt_python rt_nginx rt_postgres rt_node rt_other
```
`n_traversal` = reads/commands reaching a file via `../` (kernel-resolved paths
lose `../`, so it is read off the command line). `rt_*` one-hot the workload
runtime. `n_novel_*` / `frac_novel` compare against the per-workload baseline.

### 4.3 Configuration inputs (environment variables, read by config.go)
| Env var | Meaning | Default |
|---|---|---|
| `DETECTION_MODEL_DIR` | directory holding the model artifacts; empty = detection off | "" |
| `DETECTION_MODE` | `observe` (log only) or `enforce` (also isolate) | observe |
| `DETECTION_LATENESS` | how long to wait for late events before closing a window | 2s |
| `DETECTION_LOG` | `all` logs every decision, else only alerts/isolations | (alerts only) |

### 4.4 Model artifacts (the files in `DETECTION_MODEL_DIR`)
- **model.txt** — the LightGBM classifier (optional; absent = benign-only, rules
  + envelope still run).
- **policy.json** — classes, feature order, thresholds, window/stride (below).
- **envelope.json** — per-workload behavioural maxima for the anomaly score.
- **baseline.json** — per-workload seen binaries/paths/dests for novelty features.

### 4.5 policy.json fields (decision tuning)
```
classes          the output labels, index 0 = "benign"
feature_columns  the 52 names above, in order
tau_alert        P(attack) at/above which a window alerts
tau_isolate      P(attack) at/above which (x2 consecutive) a window isolates
tau_anomaly      envelope score at/above which a window alerts (never isolates)
window_s 10, stride_s 5, consecutive 2
```

---

## 5. Where it is called (integration points)

In **cmd/main.go**, once per agent process:

```go
detector, _ = detection.Load(cfg.ModelDir, cfg.Lateness)          // reads the 4 artifacts
responder   = detection.NewResponder(cfg.Mode, cfg.LogAll, isolator, kubeClient)
responder.Start(ctx)                                               // enforce-mode worker

for each telemetry event:
    for _, d := range detector.Observe(event) {   // adds event, returns any closed-window decisions
        responder.Handle(d)
    }
// every 2s:
for _, d := range detector.Tick(time.Now()) {      // closes windows past the watermark
    responder.Handle(d)
}
```

- `Observe(e)` buffers the event, evaluates the **immediate** (single-event)
  rules on it (see below), and returns any immediate decisions plus decisions
  for any windows that closed as a result.
- `Tick(now)` closes windows whose end + lateness ≤ now and returns their
  decisions.

### Immediate rules (low-latency path)

Deciding only at window close meant a clear-cut attack could wait up to a
stride (5s) + lateness (2s) before containment was even queued. The rules that
depend only on a **single event's own flags** (a pure `count>0`) are marked
`Immediate` and fire the instant that event arrives in `Observe`, not at window
close — "it fired in the window" is exactly "some event set its flag", so the
decision is the same, earlier. These are `cloud_metadata_access`,
`kernel_module_or_bpf`, `namespace_manipulation`, `persistence_write`,
`exec_from_temp` (all isolate), `ptrace` and `fileless_exec` (alert). Each
(pod, rule) fires at most once per window span; the event's window still yields
its own full decision at close. Immediate decisions carry `"immediate": true`
and set `window_start`/`window_end` to the event's timestamp. The three gated
rules (`shell_from_app_runtime`, `secret_read_by_app_shell`,
`setuid_exec_in_app`) read window aggregates (the no-exec-probe guard) and so
stay at window close. The model + envelope are unchanged and window-based.
- `Decide(window)` (called internally) produces one `Decision`.
- `Responder.Handle(d)` logs it and, in enforce mode on an isolate decision,
  queues the isolation.

---

## 6. What the model outputs

One **`Decision`** per window (logged as JSON, prefixed `detection:`):

```json
{
  "namespace": "hydranet-lab",
  "pod": "backend-xxxx",
  "workload": "backend",
  "window_start": "2026-12-12T07:52:10Z",
  "window_end":   "2026-12-12T07:52:20Z",
  "p_attack": 0.98,                 // 1 - P(benign) from the model
  "anomaly_score": 0.0,             // envelope score; >= tau_anomaly -> anomaly alert
  "class": "secret_access",         // benign | secret_access | file_read_traversal |
                                    //  rce_shell | persistence | reverse_shell_c2 | anomaly
  "rule_hits": ["persistence_write"],// rules that fired (omitted if none)
  "alert": true,                    // something flagged this window
  "isolate": false,                 // would cut the Pod off (only acted on in enforce mode)
  "explanation": "model: n_secret_access=12, ...; p_attack=0.980",
  "immediate": false                // true if a single-event rule fired before window close
}
```

Field meaning and how each is decided (detector.go `Decide`):
- **alert** = any rule hit **or** `p_attack >= tau_alert` **or**
  `anomaly_score >= tau_anomaly`.
- **isolate** = an **isolate-class rule** fired **or** `p_attack >= tau_isolate`
  in **two consecutive windows** for that Pod. An anomaly alone never isolates.
- **class** priority: a rule's class wins; else the model's top class if it
  alerted; else `anomaly`; else `benign`.
- **explanation** names the rules, or the top contributing features (Saabas),
  or the anomaly features that exceeded their limit.

### The six classes
`benign`, `secret_access` (reading credentials/secrets), `file_read_traversal`
(reads via `../`), `rce_shell` (dropped/fileless/`/dev/shm` execution),
`persistence` (cron, links over sensitive files, startup files),
`reverse_shell_c2` (interpreter/shell beaconing out). `anomaly` is a decision
bucket, not a trained class (the envelope flagged it).

### Current measured quality (held-out test)
macro-F1 **0.96**; incident detection **100%**; benign **0 false positives**;
per-class F1 ≥ 0.91. The benign-alert and false-isolation *rates* are 0 observed
but statistically **UNRESOLVED** — not yet proven low enough for enforce.

---

## 7. Isolation: what IS and ISN'T wired in

**Wired in:**
- The detector **produces** `isolate` decisions (rules + two-window model
  confirmation).
- The `Responder` **acts** on them **only in enforce mode**: it dedupes per Pod,
  `Get`s the Pod, calls `Isolator.Isolate(ctx, pod)` (the existing Cilium
  isolator — CCNP/CCEC network cut), and on failure forgets the Pod so a later
  isolate decision can retry. Isolation runs on a background queue so it never
  blocks event processing.

**Deliberately NOT active right now:**
- The agent is deployed in **observe mode** (`DETECTION_MODE=observe`). It logs
  `isolate: true` decisions but **does not call the isolator** — nothing is cut.
- Enforce mode is off by design until the false-isolation rate is proven. Flip
  it only after that (set `DETECTION_MODE=enforce` and roll the DaemonSet).

**Not integrated at all (out of scope / future):** auto-unisolate / recovery,
alert fan-out to Slack/webhook/SIEM, and dashboards — decisions are structured
JSON logs, ready to ship to a log pipeline, but no exporter is built.

---

## 8. How to use it

### Run / change the live model (deployed now)
It is live: image `hydranet:dev3`, ConfigMap `hydranet-detection-model`,
`DETECTION_MODE=observe`. Watch it:
```bash
kubectl --context hydranet -n hydranet-system logs ds/hydranet-agent -c hydranet | grep detection:
```
To turn on enforcement (only after the rates are proven):
```bash
kubectl --context hydranet -n hydranet-system set env ds/hydranet-agent DETECTION_MODE=enforce
```

### Retrain (Python)
```bash
cd detection/dataset && .venv/bin/python build_dataset.py --splits data/splits-lab.json
cd ../model && ./run.sh ../dataset/data/features/windows.parquet artifacts/lab
# -> artifacts/lab/{model.txt,policy.json,envelope.json,baseline.json} + report/report.md
```

### Add an authorised attack run and retrain in one step
```bash
cd lab/attack && ./retrain_from_run.sh runs/<your-run> train|val|test
```
See `lab/attack/HOW-TO-add-classes.md` for generating the run safely.

### Redeploy a retrained model to the agent
```bash
# if feature set unchanged, only the ConfigMap needs updating:
cd detection/model/artifacts/lab
kubectl --context hydranet -n hydranet-system delete configmap hydranet-detection-model
kubectl --context hydranet -n hydranet-system create configmap hydranet-detection-model \
  --from-file=model.txt --from-file=policy.json --from-file=envelope.json --from-file=baseline.json
kubectl --context hydranet -n hydranet-system rollout restart ds/hydranet-agent
# if you changed the FEATURE SET, you must also rebuild the agent image
# (docker build -t hydranet:devN .) so Go and the model agree, or it will refuse
# to load: "policy features differ from this build's features".
```

### Gotchas (learned the hard way)
- A feature added in `features.py` **must** also be added in `features.go`
  (same position in `FeatureColumns`), fixture regenerated, Go tests re-run —
  or the deployed agent refuses the model.
- `model.txt` must fit the ConfigMap (~1 MiB; current ~400 KB). Use `kubectl
  create` not `apply` (apply stores it in an oversized annotation). For a bigger
  model, gzip it — the Go loader reads `.gz`.
- In a labeller runlog, `match: {}` is falsy and skips labelling; use
  `{"descendants": true}`.

---

## 9. What is left (not the goal, the hardening)
- More benign + attack soak data to move the benign-alert and false-isolation
  rates from UNRESOLVED to PASS at 95% confidence.
- Only then: `DETECTION_MODE=enforce`.
- Optional: alert fan-out and a recovery/unisolate path.
