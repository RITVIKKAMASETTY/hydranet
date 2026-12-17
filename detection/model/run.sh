#!/usr/bin/env bash
# Train and evaluate on a windows.parquet built by dataset/build_dataset.py.
#
#   ./run.sh                                               # lab features, artifacts/lab
#   ./run.sh ../dataset/data/features-lidds/windows.parquet artifacts/lidds
#
# Extra evaluate.py options via EVAL_ARGS, e.g. EVAL_ARGS="--cluster-pods 200 --strict".
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
PY=.venv/bin/python
windows="${1:-../dataset/data/features/windows.parquet}"
out="${2:-artifacts/lab}"

"$PY" train.py --windows "$windows" --out "$out"
# shellcheck disable=SC2086
"$PY" evaluate.py --windows "$windows" --artifacts "$out" ${EVAL_ARGS:-}
