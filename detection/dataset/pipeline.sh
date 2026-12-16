#!/usr/bin/env bash
# Collect, label, build and check a set of runs in one go.
#
#   ./pipeline.sh ../../lab/traffic/runs/*            # collect from the cluster first
#   NO_COLLECT=1 ./pipeline.sh runs/run-a runs/run-b  # events already in <run>/events/
#
# Extra build_dataset.py options can be passed via BUILD_ARGS, e.g.
#   BUILD_ARGS="--splits splits.json --heldout-techniques T1611" ./pipeline.sh ...
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
PY=.venv/bin/python

if [[ $# -eq 0 ]]; then
	echo "usage: $0 <run_dir>..." >&2
	exit 2
fi

runs_dir=""
for run in "$@"; do
	run="${run%/}"
	echo "== $(basename "$run")"
	if [[ -z "${NO_COLLECT:-}" ]]; then
		"$PY" collect.py "$run"
	fi
	"$PY" label.py "$run" >/dev/null
	runs_dir="$(dirname "$run")"
done

# shellcheck disable=SC2086
"$PY" build_dataset.py ${BUILD_ARGS:-}
"$PY" quality.py --runs-dir "$runs_dir"
echo "Report: data/quality/report.md"
