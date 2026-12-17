# Benign traffic and operations generator

Roadmap step 3 in `detection/README.md`. One run drives realistic user traffic
against the lab shop and performs routine operations at random times, and
writes a ground-truth **run log** that the labeller (step 4) uses to mark the
recorded telemetry.

## What a run does

| Part | Actor | What happens |
| --- | --- | --- |
| User traffic (`locustfile.py`) | `user_traffic` | Shoppers browse, search, order and check rates; catalog managers create, restock and delete products and upload files; anonymous visitors load the React app and its assets. Load follows a compressed "day" curve with random bursts. |
| Operations (`ops.py`) | `operator` | Admin exec sessions with read-only inspection commands, rollout restarts, Pod deletions, manual `pg_dump` backups, frontend scaling, `VACUUM ANALYZE`, Alembic checks. |
| Platform | `kubelet`, `scheduler` | Exec/HTTP probes for the whole run; backup CronJob runs collected from the cluster at the end. |

Each run samples its own load level, user mix and operation rates from a seed
(`config.py`), so no two runs share the same rhythm. Operations start only after
a warm-up period (up to 10 min), which gives a clean baseline at the start of
every run. Every operation is marked `hard_negative: true` when it is expected
to look suspicious out of context.

## Setup

```bash
cd lab/traffic
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -r requirements.txt
```

## Usage

```bash
# Cluster: port-forwards svc/frontend automatically
.venv/bin/python run.py --target kubernetes --duration 3600 --fresh-start

# Local smoke test against `docker compose` (run `docker compose up -d` in lab/ first)
.venv/bin/python run.py --target compose --duration 180 --ops-speedup 15

# A campaign of runs with different seeds
caffeinate -i bash -c 'for seed in $(seq 101 120); do
  .venv/bin/python run.py --target kubernetes --duration 7200 --seed "$seed" --fresh-start
done'
```

| Option | Meaning |
| --- | --- |
| `--duration` | Run length in seconds (default 3600). |
| `--seed` | Reproduce a run's configuration; random if omitted. |
| `--fresh-start` | Restart all workloads first so startup behaviour is recorded. |
| `--no-ops` | User traffic only. |
| `--ops-speedup N` | Divide operation intervals and warm-up by N (testing only). |
| `--host` | Frontend URL instead of the automatic port-forward. |

Record telemetry at the same time by enabling `EXPORT_DIR` on the HydraNet
DaemonSet; the run log timestamps are UTC and line up with event timestamps.

On a laptop, keep the host awake for the whole campaign: idle sleep freezes
the cluster, the agent and the generator together and leaves gaps in the
telemetry. Run campaigns under `caffeinate -i` (macOS). A run whose wall time
far exceeds `--duration` is marked `host_stalled` in `manifest.json`, and
`quality.py` reports the gap as a telemetry silence.

Admin sessions visit every workload once (in random order) before the
weighted choice takes over, and each session runs all its commands in one
Pod, the one named in the run log.

## Output: `runs/<run_id>/`

| File | Content |
| --- | --- |
| `runlog.jsonl` | One JSON object per activity (schema in `runlog.py`). |
| `config.json` | Sampled traffic and operations settings. |
| `manifest.json` | Run metadata and summary (activity counts, request totals). |
| `locust_*.csv`, `locust.log` | Request statistics. |
| `ops.log` | Operations log. |

Example run-log entry:

```json
{"activity": "admin_exec_session", "actor": "operator", "label": "benign",
 "hard_negative": true, "namespace": "hydranet-lab", "workload": "backend",
 "pod": "backend-6d8f7c9b4-x2k9q", "container": "backend",
 "commands": ["df -h", "cat /app/.env", "alembic current"],
 "ts_start": "2026-12-11T10:15:02.114Z", "ts_end": "2026-12-11T10:15:31.870Z",
 "status": "ok", "run_id": "20261211T100000Z-101", "activity_id": "3f9c1e0a2b7d"}
```

Authorised test runs from your own harness should append entries in the same
format with `actor: "test_harness"`, the attack class as `label`,
`technique_id`, and either `commands` or a `match` filter so the labeller can
find the activity in the telemetry (see `detection/dataset/README.md`).

## Expected request failures

Requests made while a Pod restarts can fail with 502/500. Those failures fall
inside a logged `rollout_restart` or `delete_pod` window, so they are expected.

## Tests

```bash
.venv/bin/python -m pytest -q tests
```

## Compose differences

Under compose the backend receives settings as environment variables instead
of a mounted `/app/.env` (Docker Desktop cannot bind-mount from some external
volumes), so the `cat /app/.env` admin command fails there; frontend scaling is
skipped. Both work in Kubernetes.
