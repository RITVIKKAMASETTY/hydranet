#!/usr/bin/env python3
"""Label a collected run and write it as Parquet.

    python label.py ../../lab/traffic/runs/<run_id>
    python label.py <run_dir> --events "/elsewhere/*.jsonl" --out data/labelled

Reads <run_dir>/runlog.jsonl and manifest.json plus the event files
(default <run_dir>/events/**/*.jsonl), and writes:

    <out>/<run_id>.parquet        one row per event, with label columns
    <out>/<run_id>.summary.json   label counts, clock offset, warnings
"""

from __future__ import annotations

import argparse
import glob
import json
import sys
from pathlib import Path

import pandas as pd

from eventsio import load_events, load_runlog
from labeller import DEFAULT_MARGIN, label_run

HERE = Path(__file__).resolve().parent


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--events", action="append", help="glob of event files (repeatable)")
    parser.add_argument("--out", type=Path, default=HERE / "data" / "labelled")
    parser.add_argument("--margin", type=float, default=DEFAULT_MARGIN.total_seconds(),
                        help="seconds added to both ends of every activity window")
    parser.add_argument("--namespace", action="append", help="namespaces to keep (default: from run log)")
    args = parser.parse_args()

    manifest = json.loads((args.run_dir / "manifest.json").read_text())
    run_id = manifest["run_id"]

    patterns = args.events or [str(args.run_dir / "events" / "**" / "*.jsonl")]
    paths = sorted({Path(p) for pattern in patterns for p in glob.glob(pattern, recursive=True)})
    if not paths:
        print(f"no event files match {patterns}; run collect.py first", file=sys.stderr)
        return 1

    events = load_events(paths)
    runlog = load_runlog(args.run_dir / "runlog.jsonl")
    result = label_run(
        events, runlog, run_id,
        namespaces=set(args.namespace) if args.namespace else None,
        margin=pd.Timedelta(seconds=args.margin),
    )

    args.out.mkdir(parents=True, exist_ok=True)
    result.events.to_parquet(args.out / f"{run_id}.parquet", index=False)

    summary = {"run_id": run_id, "event_files": len(paths), "events_loaded": len(events), **result.summary()}
    (args.out / f"{run_id}.summary.json").write_text(json.dumps(summary, indent=2, default=str))

    print(json.dumps({k: summary[k] for k in (
        "run_id", "events_loaded", "events", "clock_offset_seconds", "by_label", "by_label_source",
        "hard_negative_events", "in_attack_window_unattributed")}, indent=2, default=str))
    for warning in result.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
