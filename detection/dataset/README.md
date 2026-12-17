# Dataset: recorder, labeller, windowed features, quality checks and public importers

Roadmap steps 4–6 in `../README.md`. Turns collection runs into labelled
events, then into windowed training rows:

```
HydraNet agents (EXPORT_DIR)          lab/traffic/runs/<run_id>/
  events-<node>-<ts>.jsonl   ──collect.py──▶  events/<node>/*.jsonl
                                              runlog.jsonl, manifest.json
                                                    │
                                                label.py
                                                    ▼
                                 data/labelled/<run_id>.parquet + .summary.json
                                                    │
                                          build_dataset.py
                                                    ▼
                                 data/features/events.parquet, windows.parquet (+ card, summary)
```

## Setup

```bash
cd detection/dataset
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -r requirements.txt
```

## Usage

```bash
RUN=../../lab/traffic/runs/20261211T100000Z-101

# 1. Copy the run's event files from every HydraNet agent (needs kubectl access).
.venv/bin/python collect.py "$RUN"

# 2. Label them.
.venv/bin/python label.py "$RUN"
```

`label.py --events "<glob>"` labels event files from anywhere (repeatable), and
`--margin` widens every activity window (default 2 s).

## How events are labelled

| Order | Source (`label_source`) | Rule |
| --- | --- | --- |
| 1 | `process_tree` | An activity lists `commands` (exec sessions). Each command is found as a `process_exec` outside the entrypoint tree (`in_init_tree=false`) whose arguments contain the command, in the activity's Pod and time window. Every event of that process and all its descendants gets the activity's label. |
| 1 | `event_match` | An activity has a `match` filter (see `lab/traffic/runlog.py`). Matching events get the label, plus all descendants of matched processes unless `descendants: false`. Use this for test activity that runs inside an existing process. |
| 2 | `probe` | Tetragon flags the process as a kubelet exec probe: benign, hard negative. |
| 3 | `window` | Activities without commands (restarts, Pod deletions, backups) attach to all events of the target workload in their window: benign, hard negative. They never assign attack labels. |
| 4 | `default` | Everything else: benign background behaviour. |

An attack label always wins over benign. If two attack activities claim the same
event, the earlier activity sets `label` and both appear in `labels`.

**Clock offset.** Run-log times come from the machine running the generator;
event times come from the nodes. The labeller finds exec-session commands in the
telemetry, takes the median delay as the clock offset, and shifts every window by
it. The offset is reported in the summary; a warning is raised if no session can
be found.

**Attack windows.** Events on the same workload during a test-harness activity
that are not attributed to it get `in_attack_window=true`. They may be unlogged
side effects of the test, so training should usually drop them.

## Output columns

All `telemetry.Event` fields (`core/telemetry/collector.go`), plus:

| Column | Meaning |
| --- | --- |
| `event_id` | `<run_id>:<row>` |
| `run_id` | Collection run. |
| `label` | Primary class: `benign` or an attack class. |
| `labels` | All classes claiming the event. |
| `is_attack` | `label != "benign"`. |
| `actor` | `background`, `operator`, `kubelet`, `scheduler`, `test_harness`. |
| `label_source` | See the table above. |
| `hard_negative` | Benign activity expected to look suspicious. |
| `in_attack_window` | Inside a test-harness window (attributed or not). |
| `activity_ids` | Run-log activities that claimed the event. |
| `technique_ids` | MITRE technique ids of attack activities that claimed the event. |

The summary JSON lists counts by label, source and actor, the clock offset, how
many events each activity matched, and warnings (for example commands that could
not be found, which points to missing telemetry or a wrong Pod).

## Writing test-harness entries

Append to the run's `runlog.jsonl` with `actor: "test_harness"`, the attack class
as `label`, the target `workload` or `pod`, and either:

- `commands`: commands run through `kubectl exec` (matched exactly like admin sessions), or
- `match`: e.g. `{"event_type": "process_exec", "parent_binary_regex": "python", "binary_regex": "/bin/(ba)?sh$"}`.

## Windowed dataset (`build_dataset.py`)

```bash
# All labelled runs, automatic per-run split (~70/15/15 by run-id hash)
.venv/bin/python build_dataset.py

# Explicit splits and held-out techniques
.venv/bin/python build_dataset.py --splits splits.json --heldout-techniques T1611,T1496
```

| Stage | What happens |
| --- | --- |
| Enrich | Per event: binary basename, shell / network-tool flags, executable location, file path category (`secret`, `account`, `history`, `persistence`, `web_or_code`, `other`), process-tree depth, workload runtime (python, nginx, postgres, node), seconds since container start, and a sequence token such as `process_exec:sh:app`. |
| Baseline | Per workload: binaries, parent→child pairs, normalised file paths and network destinations seen in benign events of **training** runs. Training runs are scored leave-one-run-out, so a run's own behaviour never counts as already seen. |
| Windows | 5 s windows every 1 s per Pod (`--window`, `--stride`); each event lands in five windows. Windows without events are not emitted. |
| Labels | `is_attack` when a window holds at least `--min-attack-events` attack events; `y_primary` is the class with most attack events (ties go to the more severe class); `y_labels` lists all classes; `techniques` lists MITRE ids. |
| Splits | Per run (`--splits` JSON or hash). Runs recorded back to back share events around their border; each event is kept in one run only. Attack windows of `--heldout-techniques` move to `heldout` for generalisation tests. |

Feature columns (50, listed in `features.json`) cover event counts by type,
process behaviour (shells spawned by the app, executions outside the entrypoint
tree, from temp directories, as root, setuid binaries, tree depth), file access
by category, network destinations by class, novelty against the baseline, time
since start, and the workload runtime. The benign envelope uses them.

`events.parquet` holds the same events one by one, in time order per Pod: the
sequence token, the inputs of the rules, labels and split. The sequence model and
the rules use it.

Filtering columns: `exclude_recommended` (benign window overlapping
unattributed test activity: drop when training) and `any_hard_negative`.

Throughput: about 21 s per million events.

## Quality checks (`quality.py`)

```bash
.venv/bin/python quality.py --runs-dir ../../lab/traffic/runs
```

Writes `data/quality/report.md` and `report.json`; exits 1 if any check fails.
Thresholds default to the targets in `../README.md` and can be changed with
flags (e.g. `--min-runs-per-class 5`, `--leakage-auc 0.98`).

| Group | Checks | Fails when |
| --- | --- | --- |
| Events | schema, label consistency, process-tree completeness, Kubernetes metadata, telemetry gaps | missing columns, duplicate ids, label columns disagree |
| Labelling | clock offset, labeller warnings, activities found in telemetry (`--runs-dir`) | a logged attack activity matched no events |
| Windows | feature sanity, constant features, split integrity, split overlap, held-out techniques, excluded windows | NaN/negative features, a run in several splits, over 1% of Pod windows in several splits, a held-out technique in train |
| Balance | benign runs, runs and windows per attack class, val/test attacks, attack ratio | never (warnings) |
| Hard negatives | admin sessions, restarts, Pod deletions, backups, DB maintenance, migration checks, exec probes per training run | never (warnings) |
| Leakage | single-feature AUC, attack timing within runs, attacks concentrated on one workload, train/test duplicate vectors, conflicting labels | never (warnings) |

Leakage warnings are prompts to look, not verdicts: a feature like
`n_shell_from_app` may legitimately separate classes. A warning on *time in run*
or *workload concentration* means the test runs were too regular; vary when and
where tests happen.

## Everything at once

```bash
./pipeline.sh ../../lab/traffic/runs/*                   # collect, label, build, check
NO_COLLECT=1 ./pipeline.sh ../../lab/traffic/runs/*      # events already collected
BUILD_ARGS="--heldout-techniques T1611" ./pipeline.sh ...
```

## Public datasets (`importers/`)

Public data is **secondary**: it widens coverage of real exploit behaviour, but
it is not FastAPI/React/PostgreSQL on Kubernetes, and its labels are coarser
than the lab's. Keep it in separate feature sets and report results on lab
data and public data separately.

### LID-DS 2021

Download it from the LID-DS project (https://github.com/LID-DS/LID-DS). Each
scenario folder holds `training/`, `validation/` and `test/*/` zips; each zip
holds `<name>.sc` (sysdig syscalls), `<name>.json` (metadata with exploit
times), `.pcap` and `.res`.

```bash
.venv/bin/python -m importers.lidds2021 /data/LID-DS-2021 --out data/public/lidds2021
#   --scenario CVE-2020-9484     only some scenarios (repeatable)
#   --limit 5                    first N recordings per scenario and split, for a trial run
#   --split-mode original        keep LID-DS's folders (all exploits end up in test)

.venv/bin/python build_dataset.py --labelled 'data/public/lidds2021/*.parquet' \
    --splits data/public/lidds2021/splits.json --out data/features-lidds \
    --heldout-techniques CVE-2020-13942          # optional: a scenario as a held-out variant
.venv/bin/python quality.py --labelled data/public/lidds2021 \
    --windows data/features-lidds/windows.parquet --out data/quality-lidds
```

Writes one Parquet file per scenario in the labelled-event schema, plus
`splits.json` and `import_report.json`.

How it maps:

| LID-DS syscall (direction) | HydraNet event |
|---|---|
| `execve`/`execveat` (exit) | `process_exec`; exec id `recording:pid:n`, parent from `ptid` |
| `procexit`/`exit_group` | `process_exit` |
| `open`/`openat`/`openat2`/`creat` (exit) | `file_access`, read or write from the flags |
| `connect` / `accept`/`accept4` (exit) | `net_connect` / `net_accept`, from the socket tuple |
| `set*uid`/`set*gid`/`capset` | `priv_change` |
| `unshare`, `setns`, `mount`, `ptrace`, `memfd_create`, `*init_module`, `bpf` | `syscall` |

Everything else (read, write, mmap, …) is dropped, as Tetragon does not report it either.

Caveats, which belong in any model card trained on this data:

- **Labels are time-based.** In an exploit recording, every event at or after
  the first exploit time gets the scenario's class (`label_source`
  `exploit_time`), including normal traffic that continues meanwhile.
- **Split.** LID-DS keeps every exploit recording under `test/`. The default
  `--split-mode by-recording` re-splits recordings 70/15/15 by hash, so a
  supervised model sees attacks in training. `original` keeps LID-DS's split,
  for comparison with published anomaly-detection results.
- **No Kubernetes context.** The namespace is `lidds2021`, the Pod is the
  recording, and the workload is the scenario.
- **The process tree starts mid-way.** Processes started before the recording
  get a synthetic exec id `recording:pid:0`, so `quality.py` warns that parents
  are unrecorded. `in_init_tree` is unknown, so it is set to true.
- **Parameter formats.** Paths, socket tuples and flags are parsed tolerantly.
  Check `file_events_with_path` and `net_events_with_address` in
  `import_report.json` on the first real run: low ratios mean the regexes in
  `lidds2021.py` need adjusting.
- **Class map.** `importers/class_map.json` maps scenarios to HydraNet classes.
  A scenario mapped to `null` has no clean equivalent (SQL injection, brute
  force, Juice Shop's mixed attacks); its exploit periods stay benign but are
  marked `in_attack_window`. Review the map before training.
- LID-DS 2019 has a different format and is not supported.

### ADFA-LD

```bash
.venv/bin/python -m importers.adfa_ld /data/ADFA-LD --out data/public/adfa_ld
```

Writes `traces.parquet`, one row per trace, with the syscall numbers and
their i386 names in `tokens` (from `syscalls_i386.json`, generated from the
Linux kernel's `arch/x86/entry/syscalls/syscall_32.tbl`).

- Training traces go to train, and validation traces to val.
- Each attack instance folder (for example `Web_Shell_3`) goes whole to
  train, val or test, by hash.
- Attack types without a HydraNet class are labelled `unmapped`.

ADFA-LD has no timestamps, files, network details or processes, so it
**cannot** produce windowed features. Use it only for sequence models over
syscall names, for example for pre-training or as an anomaly benchmark. It
dates from 2013 (Ubuntu 11.04, i386).

## Tests

```bash
.venv/bin/python -m pytest -q tests
```

Labelling takes about 16 s per million events on a laptop.
