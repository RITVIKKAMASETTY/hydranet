#!/usr/bin/env bash
# Drop your own authorized attack run into the dataset and retrain, with no code.
#
# You provide a run directory containing:
#   manifest.json   (run_id, namespace, ts_start, ts_end; copy an existing one and edit)
#   runlog.jsonl    (one line per attack action/pod — see templates/your-runs.jsonl)
# The actions themselves you run inside the lab pods under YOUR authorization;
# this script only captures the telemetry, labels it, rebuilds, and retrains.
#
#   ./retrain_from_run.sh /path/to/runs/<RUN_ID> train|val|test
#
set -euo pipefail
RUN_DIR="${1:?usage: retrain_from_run.sh <run_dir> <split>}"
SPLIT="${2:?split must be train|val|test}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DS="$ROOT/detection/dataset"; MODEL="$ROOT/detection/model"
RID="$(basename "$RUN_DIR")"

"$DS/.venv/bin/python" "$DS/collect.py" "$RUN_DIR"
"$DS/.venv/bin/python" "$DS/label.py"   "$RUN_DIR" --margin 15

python3 - "$DS/data/splits-lab.json" "$RID" "$SPLIT" <<'PY'
import json,sys
p,rid,split=sys.argv[1],sys.argv[2],sys.argv[3]
s=json.load(open(p)); s[rid]=split; json.dump(s,open(p,"w"),indent=1)
print("splits updated:",rid,"->",split)
PY

"$DS/.venv/bin/python" "$DS/build_dataset.py" --splits "$DS/data/splits-lab.json"
cd "$MODEL" && EVAL_ARGS="--cluster-pods 50" ./run.sh "$DS/data/features/windows.parquet" artifacts/lab
echo "done: model retrained with $RID in split '$SPLIT'"
