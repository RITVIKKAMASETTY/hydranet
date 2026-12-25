#!/usr/bin/env bash
# Fine-tune the base model on recorded normal traffic of one application.
#
#   ./finetune.sh <name> <run_dir>...
#   SPLITS=splits.json BASE=model/artifacts/lab/model.json ./finetune.sh wordpress ../lab/apps/wordpress/runs/*
#
# Copies the events of the runs from the cluster (NO_COLLECT=1 skips this), labels
# them, builds the dataset and trains. Writes model/artifacts/<name>. The runs must
# hold normal activity only: whatever is in them becomes normal for this application.
set -euo pipefail

if [[ $# -lt 2 ]]; then
	echo "usage: $0 <name> <run_dir>..." >&2
	exit 2
fi
absolute() { (cd "$(dirname "$1")" && echo "$PWD/$(basename "$1")"); }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
base="$(absolute "${BASE:-$here/model/artifacts/lab/model.json}")"
splits="${SPLITS:+$(absolute "$SPLITS")}"
name="$1"
shift
data="$here/dataset/data/apps/$name"

for run in "$@"; do
	run="$(absolute "${run%/}")"
	echo "== $(basename "$run")"
	if [[ -z "${NO_COLLECT:-}" ]]; then
		"$here/dataset/.venv/bin/python" "$here/dataset/collect.py" "$run"
	fi
	"$here/dataset/.venv/bin/python" "$here/dataset/label.py" "$run" --out "$data/labelled" >/dev/null
done

"$here/dataset/.venv/bin/python" "$here/dataset/build_dataset.py" --labelled "$data/labelled/*.parquet" \
	--out "$data/features" ${splits:+--splits "$splits"}
"$here/model/.venv/bin/python" "$here/model/train.py" --base "$base" --data "$data/features" \
	--out "$here/model/artifacts/$name"
echo "Model: model/artifacts/$name"
