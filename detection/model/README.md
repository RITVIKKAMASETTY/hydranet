# Detection model: rules, classifier, benign envelope

Scores the 10 s per-Pod windows from `detection/dataset/build_dataset.py` and
decides, per window, whether to do nothing, alert or isolate. It also gives
the attack class and the reason for every decision.

## Layers

| Layer | File | Catches | Can isolate |
|---|---|---|---|
| Rules | `rules.py` | behaviour the lab stack never shows legitimately (metadata endpoint, kernel modules, namespace changes, persistence writes, exec from /tmp) | yes, `isolate` rules alone |
| Classifier | `model.py` | known attack classes, learned from labelled runs (LightGBM, multiclass) | yes, with P(attack) ≥ τ_isolate in **2 consecutive windows** |
| Benign envelope | `envelope.py` | anything beyond the per-workload maximum seen in benign training traffic, e.g. attack variants the classifier never saw | no, alert only |

Decision policy (`model.decide`):

- **alert**: a rule hit, or P(attack) ≥ τ_alert, or envelope score ≥ τ_anomaly;
- **isolate**: an isolate rule hit, or the classifier's two-window confirmation;
- **class**: the most severe rule label, else the classifier's top attack
  class, else `anomaly`;
- **explanation**: the rules that hit, else the top LightGBM feature
  contributions (for example `model: n_shell_from_app=1 (+2.31), …;
  p_attack=0.97`), else the features beyond the envelope (for example
  `anomaly: n_dst_world=4 > benign max 0`).

The thresholds are calibrated on **benign validation windows**:

- τ_alert and τ_anomaly each keep the benign alert rate at or below 0.1%;
- τ_isolate is set above every benign pair of consecutive windows.

The floors are 0.5 for τ_alert, 0.8 for τ_isolate and 1.0 for τ_anomaly.

## Setup

```bash
uv venv -p 3.12 .venv && uv pip install -p .venv/bin/python -r requirements.txt
```

On macOS, LightGBM needs `brew install libomp`.

## Usage

```bash
./run.sh                                   # ../dataset/data/features/windows.parquet -> artifacts/lab
./run.sh ../dataset/data/features-lidds/windows.parquet artifacts/lidds
EVAL_ARGS="--cluster-pods 200 --strict" ./run.sh

# or step by step
.venv/bin/python train.py    --windows ../dataset/data/features/windows.parquet --out artifacts/lab
.venv/bin/python evaluate.py --windows ../dataset/data/features/windows.parquet --artifacts artifacts/lab
```

`train.py` writes:

| File | Contents |
|---|---|
| `model.txt` | LightGBM text model |
| `policy.json` | classes, features, thresholds, window settings |
| `envelope.json` | per-workload benign maxima |
| `train_info.json` | sizes, parameters, warnings |
| `feature_importance.csv` | gain and split counts per feature |

The training data is split `train`, without `exclude_recommended` windows. Benign
hard-negative windows get 3× weight, and classes get square-root
inverse-frequency weights. Training early-stops on `val`.

`evaluate.py` writes `report/report.md`, `metrics.json` and
`decisions.parquet` (one row per window, with the decision and explanation).
With `--strict` it exits 1 if any criterion FAILs.

## Before attack runs exist: benign-only mode

```bash
.venv/bin/python benign_check.py --windows ../dataset/data/features/windows.parquet   # false alarms per rule / envelope
.venv/bin/python train.py --benign-only --windows ../dataset/data/features/windows.parquet --out artifacts/benign
```

`--benign-only` writes a policy with the single class `benign` and no
`model.txt`. That leaves two layers:

- **Rules:** isolate rules still isolate.
- **Benign envelope:** still alerts, and is calibrated on held-out benign runs.

Both `evaluate.py` and the Go agent accept this policy. Use it to run the
agent in `observe` mode on real traffic while attack runs are being recorded.

## Reading the report

Each acceptance criterion from `detection/README.md` gets a value, a
one-sided **95% confidence bound** and a status:

- **PASS**: the bound meets the target;
- **FAIL**: the point estimate misses it;
- **UNRESOLVED**: the data agree with the target but are too few to show it;
- **N/A**: no data, for example no `heldout` split.

How much data PASS needs, at zero errors:

| Criterion | Needed for PASS |
|---|---|
| benign alert rate < 0.1% | about 3,000 benign test windows (about 4 Pod-hours at a 5 s stride) |
| ≤ 1 false isolation per cluster-week | about 3 × Pods × 168 benign Pod-hours (25,200 for `--cluster-pods 50`) |
| ≥ 95% known-class detection | about 59 test incidents, all detected |
| ≥ 80% held-out detection | about 14 held-out incidents, all detected |

The false-isolation bound is the one the lab cannot reach quickly. Plan
long benign soak runs, or measure it in a staging cluster.

Counting rules:

- An **incident** is a run of attack windows of one Pod with no gap longer
  than one window. It counts as detected if any of its windows alerts.
- **Delay** is the time from the incident's first window to its first alert.
- **Not measured offline**: "decision within 1–2 s" and "< 1 ms in Go". The
  report lists the Python latency, model-only predict time and tree count as
  INFO.

Other sections of the report:

- incidents per class, with how many were isolated and how many got the
  right class;
- window-level precision, recall and F1, plus a confusion matrix;
- hits per rule on benign and attack windows. A rule with benign hits (⚠)
  must be narrowed or demoted to `alert`;
- the first 20 false alerts outside training, with their explanations.

## Deploying to the agent

`core/detection` runs the same rules, classifier and envelope inside the
HydraNet agent. It reads `model.txt`, `policy.json`, `envelope.json` and
`baseline.json` from `DETECTION_MODEL_DIR`. See `core/detection/README.md`
for the ConfigMap and the `observe`/`enforce` modes.

After changing `features.py`, `rules.py`, `envelope.py` or `model.py`, run
`make_go_fixture.py` and `go test ./core/detection/`: the Go tests compare
the port with this code.

## Known limits

- **Untested on real data.** The code is tested on synthetic feature vectors
  only. Real performance is unknown until lab runs (benign, plus authorised
  attack runs) are recorded.
- **The rules assume the lab stack.** The shell and secret rules skip
  container start-up (entrypoint scripts) and exec probes. Re-check the rules
  table on each new workload.
- **The envelope is crude.** It is a per-feature maximum, so a single noisy
  benign training window widens it for good. Use enough benign runs, and
  watch `anomaly_only` in `alerts_by_source`.
- **LID-DS windows score differently.** They carry time-based labels and no
  Kubernetes context (see `dataset/README.md`). Report them separately and
  don't merge them into the lab model's acceptance results.

## Tests

```bash
.venv/bin/python -m pytest -q tests
```
