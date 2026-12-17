#!/usr/bin/env bash
# Train and evaluate on a folder written by dataset/build_dataset.py.
#
#   ./run.sh                                               # lab features, artifacts/lab
#   ./run.sh ../dataset/data/features-other artifacts/other
#
# Extra evaluate.py options via EVAL_ARGS, e.g. EVAL_ARGS="--cluster-pods 200 --strict".
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
PY=.venv/bin/python
data="${1:-../dataset/data/features}"
out="${2:-artifacts/lab}"

"$PY" train.py --data "$data" --out "$out"
# shellcheck disable=SC2086
"$PY" evaluate.py --data "$data" --artifacts "$out" ${EVAL_ARGS:-}
