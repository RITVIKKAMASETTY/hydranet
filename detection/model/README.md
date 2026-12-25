# Detection model: rules, sequence model, benign envelope

Scores the event stream of each Pod from `detection/dataset/build_dataset.py` and
decides, at every event, whether to do nothing, alert or isolate.

## Layers

| Layer | File | Catches | Names the attack |
|---|---|---|---|
| Rules | `rules.py` | known suspicious actions: metadata endpoint, kernel modules, namespace changes, persistence writes, exec from /tmp, shells started by the app | yes |
| Sequence model | `seqmodel.py` | events that do not fit what the Pod did just before | no (`anomaly`) |
| Benign envelope | `envelope.py` | counts beyond the per-workload maximum seen in benign training traffic | no (`anomaly`) |

### Sequence model

Each event becomes a token, for example `process_exec:python3.12:app`. A small
GRU (24-dimensional embedding, 48 hidden units, about 18,500 parameters) reads a
Pod's tokens as one stream and predicts the next one. It trains on **benign
Pods only**. An event it did not expect gets a high *surprise* (negative
log-likelihood).

An event type never seen in training gets a high but bounded surprise, because
the GRU's prediction is mixed with 1% of the plain token frequencies.

An autoencoder on the same tokens was also tried. It missed more attacks mixed
into backend traffic and raised more false alerts, so the predictor was kept.

### Severity and decision (`model.py`)

Each Pod has a running severity. It depends on what happened, not on how long it
took:

| Event | Change |
|---|---|
| more surprising than 99% of benign events | + the excess, at most 8 |
| hits a weak rule (metadata endpoint, kernel module or BPF, namespaces, persistence write, exec from a temp directory) | + 4, once per rise |
| hits a strong rule (all others) | + 8, once per rise |
| normal | − 0.1 at most, and − 1 per second at most for all normal events together |

- **alert**: a new rule hit, one event with surprise ≥ τ_event, or severity ≥
  τ_alert. The envelope alerts separately, per 5 s window;
- **isolate**: severity ≥ τ_isolate and at least one rule hit since the severity
  was last 0. A database's first start is very unusual but hits no rule, so it
  only alerts;
- **class**: the most severe rule label, else `anomaly`;
- **explanation**: the rules, the latest events that raised the severity, and the
  severity.

All thresholds come from benign data. τ_event and τ_alert share a budget of 0.1%
of benign validation events. τ_isolate is 25% above the highest severity any
benign Pod reached, and always above one very unusual event plus a weak rule.

## Setup

```bash
uv venv -p 3.12 .venv && uv pip install -p .venv/bin/python -r requirements.txt
```

## Usage

```bash
./run.sh                                   # ../dataset/data/features -> artifacts/lab
EVAL_ARGS="--cluster-pods 200 --strict" ./run.sh

# or step by step (training takes about a minute on a laptop CPU)
.venv/bin/python train.py    --data ../dataset/data/features --out artifacts/lab
.venv/bin/python evaluate.py --data ../dataset/data/features --artifacts artifacts/lab

# fine-tune an existing model on another workload's benign events (../finetune.sh does all steps)
.venv/bin/python train.py --base artifacts/lab/model.json --data <features folder> --out artifacts/<name>
```

`train.py` writes `model.json`, `policy.json`, `envelope.json`, `baseline.json`
and `train_info.json`. `evaluate.py` writes `report/report.md`, `metrics.json`
and `decisions.parquet`; with `--strict` it exits 1 if a criterion FAILs.
`benign_check.py` counts false alarms of the rules and the envelope alone.

## Results on the lab data

The numbers below use three training seeds (7, 8 and 9; the default is 7).

**Attacks inside the real backend Pod.** 51 runs of public test tools (Atomic Red
Team, Falco event-generator) recorded in the lab's backend, replayed through the
Go engine. Each run starts from a Pod that has seen normal traffic only.

| | Seed 7 | Seed 8 | Seed 9 | Earlier 5 s rule |
|---|---|---|---|---|
| Runs detected | 51 of 51 | 51 of 51 | 51 of 51 | 48 of 51 |
| Runs that reach isolation | 38 of 51 | 41 of 51 | 38 of 51 | 0 of 51 |
| Isolation after the run starts, median / slowest | 0.02 s / 1.7 s | 0.01 s / 1.7 s | 0.02 s / 2.0 s | – |

The rest alert only. In nine runs (three tests) no rule matched. The others are
one or two events, not severe enough on their own.

**Lab test split.** 4,946 benign events, 13 attack incidents in Pods of their own.

| | Seed 7 | Seed 8 | Seed 9 |
|---|---|---|---|
| Incidents detected | 13 of 13 | 13 of 13 | 13 of 13 |
| Incidents that reach isolation | 5 of 13 | 5 of 13 | 5 of 13 |
| Benign events with an alert (target < 0.1%) | 0.14% | 0.16% | 0.20% |
| False isolations (2.5 Pod-hours) | 0 | 0 | 0 |

The false-alert target is **missed**. The alerts are 7 to 10 single events that are
rare in the lab: nginx workers stopping, operator commands, one outbound
connection. For the 8 incidents without isolation no rule fired.

**Recorded live traffic.** In 25,245 events not used for training, the only Pods
that reached isolation were the two in which harmless test actions had been run
on purpose. A first start of PostgreSQL alerted and was not isolated.

**Stress test** (`stress.py`, seed 7, without rules): attack events placed after
normal backend events alert in 100% of the cases, also with 10 normal events
between every two attack events. Scoring by token frequency alone does as well
there, because most attack events never occur in benign data. With only event
types known from benign data, the GRU alerts on 93% and frequency alone on 7%.
Recognising a wrong order of familiar events is what the GRU adds.

## Reading the report

Each acceptance criterion from `detection/README.md` gets a value, a one-sided
**95% confidence bound** and a status:

- **PASS**: the bound meets the target;
- **FAIL**: the point estimate misses it;
- **UNRESOLVED**: the data agree with the target but are too few to show it;
- **N/A**: no data, for example no `heldout` split.

How much data PASS needs, at zero errors:

| Criterion | Needed for PASS |
|---|---|
| benign alert rate < 0.1% | about 3,000 benign test events |
| ≤ 1 false isolation per cluster-week | about 3 × Pods × 168 benign Pod-hours (25,200 for `--cluster-pods 50`) |
| ≥ 95% known-class detection | about 59 test incidents, all detected |
| ≥ 80% held-out detection | about 14 held-out incidents, all detected |

An **incident** is a run of attack events of one Pod with no gap over 5 s. It
counts as detected if any of its events alerts. Times run from its first event.

## Known limits

- **Few attacks.** The test split has one or two incidents of each class except
  `rce_shell`. The placement inside backend traffic is synthetic.
- **Settings chosen with the attacks in view.** The thresholds use benign data
  only, but the decay, the cap and the single-event alert were picked by comparing
  results on the 51 attack runs. New attacks are needed for an independent number.
- **Slow attacks in very busy Pods.** With 20 normal events per second, one attack
  event every 5 s still isolates. One every 10 s or more mostly only alerts (see
  `../BENCHMARK.md`).
- **No rule, no isolation.** An attack that hits no rule only alerts, however
  unusual it is.
- **Very fast attacks can finish first.** Isolation starts at the deciding event
  and cuts the network. It does not undo or stop local actions.
- **Idle Pods are forgotten.** An attacker who waits ten minutes in a Pod without
  any events starts again at 0.
- **The rules assume the lab stack.** Shell and secret rules skip container
  start-up and exec probes. Re-check the rules table on each new workload.
- **The envelope is crude.** One noisy benign training window widens it for good.
- **LID-DS windows score differently.** They carry time-based labels and no
  Kubernetes context (see `dataset/README.md`). Report them separately.

After changing `features.py`, `rules.py`, `envelope.py`, `seqmodel.py` or
`model.py`, run `make_go_fixture.py` and `go test ./core/detection/`.
