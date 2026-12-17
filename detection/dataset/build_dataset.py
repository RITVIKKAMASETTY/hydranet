#!/usr/bin/env python3
"""Build the windowed training dataset from labelled runs.

    python build_dataset.py                               # data/labelled/*.parquet
    python build_dataset.py --splits splits.json --heldout-techniques T1611,T1496

Splits are assigned per run (never per window) so neighbouring windows of one
run cannot leak across train and test. Give them explicitly with --splits
({"<run_id>": "train" | "val" | "test"}) or let the script assign them
deterministically (about 70/15/15) from a hash of the run id.

Attack windows whose techniques are listed in --heldout-techniques move to a
separate "heldout" split, to measure detection of variants never seen in
training.

Output (default data/features/):
    events.parquet       one row per event, in time order per Pod: token, rule inputs, labels, split
    windows.parquet      one row per (run, Pod, window): features, labels, split
    baseline.parquet     normal-behaviour items per workload (training runs)
    features.json        feature column list and build settings
    summary.json         counts per split and class
    dataset_card.md      human-readable description
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from features import BENIGN, EVENT_COLUMNS, FEATURE_COLUMNS, Baseline, enrich, finalize, windowize

HERE = Path(__file__).resolve().parent
SPLITS = ("train", "val", "test")


def assign_splits(run_ids: list[str], explicit: dict[str, str]) -> dict[str, str]:
    unknown = {s for s in explicit.values() if s not in SPLITS}
    if unknown:
        raise ValueError(f"unknown split names: {sorted(unknown)}")

    remaining = sorted((r for r in run_ids if r not in explicit),
                       key=lambda r: hashlib.sha1(r.encode()).hexdigest())
    n = len(remaining)
    n_val = n_test = 1 if n >= 3 else 0
    if n >= 10:
        n_val = n_test = round(0.15 * n)
    splits = dict(explicit)
    for i, run_id in enumerate(remaining):
        splits[run_id] = "val" if i < n_val else "test" if i < n_val + n_test else "train"
    return {r: splits[r] for r in run_ids}


def _one_run_per_event(events: pd.DataFrame) -> pd.DataFrame:
    """Keep each event in one run only.

    collect.py copies event files with time slack, so runs recorded one after
    the other share the events around their border. Left in, the same windows
    would end up in several runs, and so in several splits. Of the copies, keep
    the one that lies deepest inside its run.
    """
    run = events.groupby("run_id")["ts"]
    depth = np.minimum(events["ts"] - run.transform("min"), run.transform("max") - events["ts"])
    identity = ["namespace", "pod", "ts", "event_type", "exec_id", "file_path", "function", "dst_ip", "dst_port"]
    order = depth.sort_values(ascending=False, kind="stable").index
    # Equal events within one run are separate events: number them.
    copy = events.groupby(["run_id", *identity], dropna=False).cumcount()
    repeated = events[identity].assign(copy=copy).loc[order].duplicated()
    return events[~repeated.reindex(events.index)].reset_index(drop=True)


def _dedupe_attack_pods(events: pd.DataFrame) -> pd.DataFrame:
    """Keep an attacked Pod's events only in its home run.

    The time slack of collect.py can also bring a neighbouring run's attack Pod
    into a run, labelled benign there. A Pod attacked in some run keeps its
    events only in the run where it has the most attack events.
    """
    attack = events[events["is_attack"]]
    if attack.empty:
        return events
    home = attack.groupby(["pod", "run_id"]).size().reset_index(name="n").sort_values("n", ascending=False)
    home = home.drop_duplicates("pod").set_index("pod")["run_id"]
    expected = events["pod"].map(home)
    return events[expected.isna() | (expected == events["run_id"])].reset_index(drop=True)


def build(labelled: pd.DataFrame, splits: dict[str, str], heldout: set[str],
          window_s: int, stride_s: int, min_attack_events: int) -> tuple[pd.DataFrame, pd.DataFrame, Baseline]:
    train_runs = {r for r, s in splits.items() if s == "train"}
    events = _one_run_per_event(_dedupe_attack_pods(enrich(labelled)))
    baseline = Baseline.fit(events, train_runs)
    events = pd.concat([events, baseline.novelty(events)], axis=1)

    windows = finalize(windowize(events, window_s, stride_s, min_attack_events))
    windows["split"] = windows["run_id"].map(splits)
    if heldout:
        mask = (windows["is_attack"] == 1) & windows["techniques"].map(lambda ts: bool(set(ts) & heldout))
        windows.loc[mask, "split"] = "heldout"

    stream = events.loc[events["pod"].fillna("") != "", EVENT_COLUMNS]
    stream = stream.sort_values(["run_id", "namespace", "pod", "ts"], kind="stable").reset_index(drop=True)
    stream["split"] = stream["run_id"].map(splits)
    if heldout:
        mask = stream["is_attack"] & stream["technique_ids"].map(lambda ts: bool(set(ts) & heldout))
        stream.loc[mask, "split"] = "heldout"
    return stream, windows, baseline


def summarize(windows: pd.DataFrame, baseline: Baseline, settings: dict) -> dict:
    table = windows.groupby(["split", "y_primary"]).size().unstack(fill_value=0)
    return {
        "settings": settings,
        "runs": windows.groupby("split")["run_id"].nunique().to_dict(),
        "windows": windows.groupby("split").size().to_dict(),
        "windows_by_class": {split: row[row > 0].to_dict() for split, row in table.iterrows()},
        "hard_negative_windows": windows.groupby("split")["any_hard_negative"].sum().to_dict(),
        "exclude_recommended": windows.groupby("split")["exclude_recommended"].sum().to_dict(),
        "baseline": baseline.summary(),
    }


def dataset_card(summary: dict) -> str:
    lines = [
        "# HydraNet detection dataset",
        "",
        f"Windows of {summary['settings']['window_s']} s every {summary['settings']['stride_s']} s per Pod, "
        "built from labelled Tetragon telemetry (see `detection/dataset/README.md`).",
        "",
        "## Splits",
        "",
        "| Split | Runs | Windows | Hard-negative windows | Exclude recommended |",
        "| --- | --- | --- | --- | --- |",
    ]
    for split in sorted(summary["windows"]):
        lines.append(
            f"| {split} | {summary['runs'].get(split, 0)} | {summary['windows'][split]} | "
            f"{summary['hard_negative_windows'].get(split, 0)} | {summary['exclude_recommended'].get(split, 0)} |"
        )
    classes = sorted({c for row in summary["windows_by_class"].values() for c in row},
                     key=lambda c: (c != BENIGN, c))
    splits = sorted(summary["windows_by_class"])
    lines += ["", "## Windows by primary class", "", "| Class | " + " | ".join(splits) + " |",
              "| --- |" + " --- |" * len(splits)]
    for cls in classes:
        lines.append(f"| {cls} | " + " | ".join(
            str(summary["windows_by_class"][s].get(cls, 0)) for s in splits) + " |")
    lines += [
        "",
        "## Notes",
        "",
        "- Splits are per run; heldout holds attack windows of held-out techniques.",
        "- Novelty features compare against benign behaviour of *training* runs; training runs are "
        "scored leave-one-run-out.",
        "- Drop `exclude_recommended == 1` windows when training.",
        f"- Feature columns: {len(FEATURE_COLUMNS)} (listed in `features.json`). The sequence "
        "model reads `events.parquet`, the same events one by one.",
    ]
    if summary["runs"].get("train", 0) < 3:
        lines.append("- **Warning:** fewer than 3 training runs; novelty features are unreliable.")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--labelled", action="append", help="glob of labelled parquet files (repeatable)")
    parser.add_argument("--splits", type=Path, help="JSON mapping run_id -> train|val|test")
    parser.add_argument("--heldout-techniques", default="", help="comma-separated MITRE technique ids")
    parser.add_argument("--window", type=int, default=5, help="window length in seconds")
    parser.add_argument("--stride", type=int, default=1, help="window stride in seconds")
    parser.add_argument("--min-attack-events", type=int, default=1)
    parser.add_argument("--out", type=Path, default=HERE / "data" / "features")
    args = parser.parse_args()

    patterns = args.labelled or [str(HERE / "data" / "labelled" / "*.parquet")]
    paths = sorted({Path(p) for pattern in patterns for p in glob.glob(pattern)})
    if not paths:
        print(f"no labelled runs match {patterns}; run label.py first", file=sys.stderr)
        return 1

    labelled = pd.concat([pd.read_parquet(p) for p in paths], ignore_index=True)
    labelled = labelled.sort_values(["run_id", "ts"], kind="stable").reset_index(drop=True)
    run_ids = sorted(labelled["run_id"].unique())

    explicit = json.loads(args.splits.read_text()) if args.splits else {}
    splits = assign_splits(run_ids, explicit)
    heldout = {t.strip() for t in args.heldout_techniques.split(",") if t.strip()}

    events, windows, baseline = build(labelled, splits, heldout, args.window, args.stride, args.min_attack_events)

    settings = {"window_s": args.window, "stride_s": args.stride, "min_attack_events": args.min_attack_events,
                "heldout_techniques": sorted(heldout), "labelled_files": [p.name for p in paths],
                "splits": splits}
    summary = summarize(windows, baseline, settings)

    args.out.mkdir(parents=True, exist_ok=True)
    events.to_parquet(args.out / "events.parquet", index=False)
    windows.to_parquet(args.out / "windows.parquet", index=False)
    baseline.counts.to_parquet(args.out / "baseline.parquet", index=False)
    (args.out / "features.json").write_text(json.dumps(
        {"feature_columns": FEATURE_COLUMNS, "label_columns": ["y_primary", "y_labels", "is_attack"],
         **settings}, indent=2))
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2, default=str))
    (args.out / "dataset_card.md").write_text(dataset_card(summary))

    print(json.dumps({k: summary[k] for k in ("runs", "windows", "windows_by_class")}, indent=2, default=str))
    if summary["runs"].get("train", 0) < 3:
        print("warning: fewer than 3 training runs; novelty features are unreliable", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
