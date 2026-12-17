#!/usr/bin/env python3
"""Dataset quality checks: consistency, coverage, balance and leakage.

    python quality.py                                   # defaults under data/
    python quality.py --runs-dir ../../lab/traffic/runs --min-runs-per-class 5

Reads labelled runs (data/labelled/*.parquet and their .summary.json), the
windowed dataset (data/features/windows.parquet) and, if --runs-dir is given,
the run logs. Writes data/quality/report.md and report.json and exits 1 when
any check FAILs.

Status meanings
    FAIL  the dataset is wrong or unusable as is (fix before training)
    WARN  usable, but weaker than the targets in detection/README.md
    PASS  meets the target
"""

from __future__ import annotations

import argparse
import glob
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

from features import BENIGN, CLASS_PRIORITY, FEATURE_COLUMNS

HERE = Path(__file__).resolve().parent
ATTACK_CLASSES = sorted(CLASS_PRIORITY)
# Hard negatives the benign data must contain (activity names in run logs).
HARD_NEGATIVE_ACTIVITIES = [
    "admin_exec_session", "rollout_restart", "delete_pod", "db_maintenance", "migration_check",
]
BACKUP_ACTIVITIES = {"manual_backup", "scheduled_backup"}
# Parents that start containers' processes; their children are tree roots.
RUNTIME_PARENTS = r"^(?:runc|crun|conmon|containerd|containerd-shim.*|docker.*|runc:.*)$"


@dataclass
class Check:
    group: str
    name: str
    status: str  # PASS | WARN | FAIL
    detail: str
    data: dict = field(default_factory=dict)


@dataclass
class Thresholds:
    min_benign_runs: int = 20
    min_runs_per_class: int = 3
    min_windows_per_class: int = 50
    max_orphan_exec_fraction: float = 0.2
    min_metadata_complete: float = 0.95
    max_clock_offset_s: float = 30.0
    max_event_gap_s: float = 120.0
    leakage_auc: float = 0.99
    max_cross_split_attack_duplicates: float = 0.2
    min_hard_negative_runs: int = 3
    max_split_overlap: float = 0.01


def auc(scores: pd.Series, positive: pd.Series) -> float:
    """Rank-based ROC AUC (Mann-Whitney), symmetric: max(AUC, 1 - AUC)."""
    positive = positive.astype(bool)
    n_pos, n_neg = int(positive.sum()), int((~positive).sum())
    if n_pos == 0 or n_neg == 0:
        return float("nan")
    ranks = scores.rank(method="average")
    value = (ranks[positive].sum() - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg)
    return float(max(value, 1 - value))


# --------------------------------------------------------------------------
# Event-level checks
# --------------------------------------------------------------------------

def check_events(events: pd.DataFrame, t: Thresholds) -> list[Check]:
    checks = []
    g = "events"

    required = {"event_id", "run_id", "ts", "event_type", "exec_id", "parent_exec_id", "label", "labels",
                "is_attack", "hard_negative", "in_attack_window", "label_source", "actor"}
    missing = sorted(required - set(events.columns))
    if missing:
        return [Check(g, "schema", "FAIL", f"missing columns: {missing}")]

    problems = []
    if events["ts"].isna().any():
        problems.append(f"{int(events['ts'].isna().sum())} events without timestamp")
    if not events["event_id"].is_unique:
        problems.append(f"{int(events['event_id'].duplicated().sum())} duplicate event_id")
    checks.append(Check(g, "schema", "FAIL" if problems else "PASS",
                        "; ".join(problems) or f"{len(events):,} events, {events['run_id'].nunique()} runs"))

    # Label columns must agree with each other.
    attack = events["label"] != BENIGN
    inconsistent = {
        "is_attack != (label != benign)": int((events["is_attack"] != attack).sum()),
        "label not in labels": int((~pd.Series(
            [lab in list(labs) for lab, labs in zip(events["label"], events["labels"], strict=True)],
            index=events.index)).sum()),
        "attack marked hard_negative": int((attack & events["hard_negative"]).sum()),
        "attack outside attack window": int((attack & ~events["in_attack_window"]).sum()),
    }
    bad = {k: v for k, v in inconsistent.items() if v}
    checks.append(Check(g, "label consistency", "FAIL" if bad else "PASS",
                        ", ".join(f"{k}: {v}" for k, v in bad.items()) or "label columns agree", bad))

    # Process tree completeness: exec events whose parent is an ordinary process
    # whose own exec was never recorded (dropped events, or processes started
    # before recording). Children of the container runtime (entrypoints, exec
    # sessions, probes) legitimately have no recorded parent.
    execs = events[events["event_type"] == "process_exec"]
    known = set(zip(execs["run_id"], execs["exec_id"], strict=True))
    parent_base = execs.get("parent_binary", pd.Series("", index=execs.index)).fillna("").str.rsplit("/", n=1).str[-1]
    runtime_parent = parent_base.str.contains(RUNTIME_PARENTS, regex=True) | (parent_base == "")
    child = execs[(execs["parent_exec_id"] != "") & ~runtime_parent]
    orphans = [(r, p) not in known for r, p in zip(child["run_id"], child["parent_exec_id"], strict=True)]
    orphan_fraction = float(np.mean(orphans)) if orphans else 0.0
    checks.append(Check(
        g, "process tree completeness",
        "WARN" if orphan_fraction > t.max_orphan_exec_fraction else "PASS",
        f"{orphan_fraction:.1%} of exec events have an unrecorded parent process "
        f"(limit {t.max_orphan_exec_fraction:.0%})",
        {"orphan_fraction": round(orphan_fraction, 4)},
    ))

    if "metadata_complete" in events:
        complete = float(events["metadata_complete"].mean()) if len(events) else 1.0
        checks.append(Check(g, "Kubernetes metadata", "WARN" if complete < t.min_metadata_complete else "PASS",
                            f"{complete:.1%} of events carry Pod/container metadata "
                            f"(target {t.min_metadata_complete:.0%})"))

    # Telemetry gaps per node: long silences suggest a dropped agent or stream.
    gaps = {}
    for (run, node), frame in events.groupby(["run_id", "node"] if "node" in events else ["run_id"]):
        diffs = frame["ts"].sort_values().diff().dt.total_seconds()
        if len(diffs) and diffs.max() > t.max_event_gap_s:
            gaps[f"{run}/{node}"] = round(float(diffs.max()), 1)
    checks.append(Check(g, "telemetry gaps", "WARN" if gaps else "PASS",
                        f"silences over {t.max_event_gap_s:.0f}s: {gaps}" if gaps else "no long silences", gaps))
    return checks


# --------------------------------------------------------------------------
# Labelling (run-log matching) checks
# --------------------------------------------------------------------------

def check_labelling(summaries: list[dict], runlogs: dict[str, pd.DataFrame], t: Thresholds) -> list[Check]:
    checks = []
    g = "labelling"

    offsets = {s["run_id"]: s.get("clock_offset_seconds", 0) for s in summaries}
    far = {r: o for r, o in offsets.items() if abs(o) > t.max_clock_offset_s}
    checks.append(Check(g, "clock offset", "WARN" if far else "PASS",
                        f"runs with |offset| > {t.max_clock_offset_s:.0f}s: {far}" if far
                        else f"{len(offsets)} runs within ±{t.max_clock_offset_s:.0f}s", offsets))

    warnings = {s["run_id"]: s.get("warnings", []) for s in summaries if s.get("warnings")}
    checks.append(Check(g, "labeller warnings", "WARN" if warnings else "PASS",
                        f"{sum(len(w) for w in warnings.values())} warnings in {len(warnings)} runs"
                        if warnings else "none", warnings))

    if runlogs:
        unmatched, attack_unmatched = [], []
        for run_id, runlog in runlogs.items():
            summary = next((s for s in summaries if s["run_id"] == run_id), {})
            matched = summary.get("activities_matched", {})
            for _, row in runlog.iterrows():
                if row["status"] != "ok" or row["actor"] in ("user_traffic", "kubelet"):
                    continue
                if matched.get(row["activity_id"], 0) == 0:
                    name = f"{run_id}:{row['activity']}:{row['activity_id']}"
                    unmatched.append(name)
                    if row["label"] != BENIGN:
                        attack_unmatched.append(name)
        status = "FAIL" if attack_unmatched else "WARN" if unmatched else "PASS"
        checks.append(Check(g, "activities found in telemetry", status,
                            f"{len(unmatched)} logged activities matched no events "
                            f"({len(attack_unmatched)} of them attacks)" if unmatched
                            else "every logged activity matched events",
                            {"unmatched": unmatched[:50]}))
    return checks


# --------------------------------------------------------------------------
# Window-level checks
# --------------------------------------------------------------------------

def check_windows(windows: pd.DataFrame, t: Thresholds) -> list[Check]:
    checks = []
    g = "windows"
    features = [c for c in FEATURE_COLUMNS if c in windows]

    missing = sorted(set(FEATURE_COLUMNS) - set(features))
    values = windows[features].to_numpy(dtype="float64")
    problems = []
    if missing:
        problems.append(f"missing features: {missing}")
    if not np.isfinite(values).all():
        problems.append(f"{int((~np.isfinite(values)).sum())} NaN/inf feature values")
    counts = [c for c in features if c.startswith("n_")]
    if (windows[counts] < 0).to_numpy().any():
        problems.append("negative counts")
    if not windows["window_id"].is_unique:
        problems.append(f"{int(windows['window_id'].duplicated().sum())} duplicate window_id")
    checks.append(Check(g, "feature sanity", "FAIL" if problems else "PASS",
                        "; ".join(problems) or f"{len(windows):,} windows, {len(features)} finite features"))

    train = windows[windows["split"] == "train"]
    constant = [c for c in features if train[c].nunique() <= 1] if len(train) else []
    checks.append(Check(g, "constant features", "WARN" if constant else "PASS",
                        f"{len(constant)} features never vary in train: {constant}" if constant
                        else "every feature varies in train", {"constant": constant}))

    # Splits: each run in exactly one of train/val/test (heldout is extra).
    per_run = windows[windows["split"] != "heldout"].groupby("run_id")["split"].nunique()
    shared = per_run[per_run > 1].index.tolist()
    checks.append(Check(g, "split integrity", "FAIL" if shared else "PASS",
                        f"runs in several splits: {shared}" if shared else
                        f"runs per split: {windows.groupby('split')['run_id'].nunique().to_dict()}"))

    # The same Pod at the same time in two splits is the same telemetry. A few
    # windows on the border between two runs are expected; they share no events.
    moments = windows[windows["split"] != "heldout"].groupby(["namespace", "pod", "window_start"])["split"].nunique()
    overlap = float((moments > 1).mean()) if len(moments) else 0.0
    checks.append(Check(g, "split overlap", "FAIL" if overlap > t.max_split_overlap else "PASS",
                        f"{overlap:.2%} of Pod windows appear in more than one split "
                        f"(limit {t.max_split_overlap:.0%})"))

    heldout = windows[windows["split"] == "heldout"]
    if len(heldout):
        held = {tech for ts in heldout["techniques"] for tech in ts}
        leaked = {tech for ts in train.loc[train["is_attack"] == 1, "techniques"] for tech in ts} & held
        checks.append(Check(g, "held-out techniques", "FAIL" if leaked else "PASS",
                            f"held-out techniques in train: {sorted(leaked)}" if leaked
                            else f"{len(held)} techniques held out, none in train"))

    excluded = float(windows["exclude_recommended"].mean()) if len(windows) else 0.0
    checks.append(Check(g, "excluded windows", "WARN" if excluded > 0.1 else "PASS",
                        f"{excluded:.1%} of windows recommended for exclusion "
                        "(benign windows overlapping unattributed test activity)"))
    return checks


def check_balance(windows: pd.DataFrame, t: Thresholds) -> list[Check]:
    checks = []
    g = "balance"
    train = windows[(windows["split"] == "train") & (windows["exclude_recommended"] == 0)]

    benign_runs = train.loc[train["is_attack"] == 0, "run_id"].nunique()
    checks.append(Check(g, "benign runs", "WARN" if benign_runs < t.min_benign_runs else "PASS",
                        f"{benign_runs} training runs with benign windows (target ≥ {t.min_benign_runs})"))

    exploded = train[train["is_attack"] == 1].explode("y_labels")
    runs = exploded.groupby("y_labels")["run_id"].nunique()
    wins = exploded.groupby("y_labels").size()
    table = {}
    weak, absent = [], []
    for cls in ATTACK_CLASSES:
        n_runs, n_windows = int(runs.get(cls, 0)), int(wins.get(cls, 0))
        table[cls] = {"runs": n_runs, "windows": n_windows}
        if n_runs == 0:
            absent.append(cls)
        elif n_runs < t.min_runs_per_class or n_windows < t.min_windows_per_class:
            weak.append(cls)
    status = "WARN" if absent or weak else "PASS"
    detail = []
    if absent:
        detail.append(f"no training data: {absent}")
    if weak:
        detail.append(f"below target (≥{t.min_runs_per_class} runs, ≥{t.min_windows_per_class} windows): {weak}")
    checks.append(Check(g, "attack classes", status, "; ".join(detail) or "every class meets the target", table))

    for split in ("val", "test", "heldout"):
        part = windows[windows["split"] == split]
        if split != "heldout" and len(part) and part["is_attack"].sum() == 0:
            checks.append(Check(g, f"{split} attacks", "WARN",
                                f"{split} split has no attack windows: detection cannot be evaluated"))

    ratio = float(train["is_attack"].mean()) if len(train) else 0.0
    checks.append(Check(g, "attack ratio", "PASS" if 0.001 <= ratio <= 0.5 else "WARN",
                        f"{ratio:.2%} of training windows are attacks"))
    return checks


def check_hard_negatives(events: pd.DataFrame, windows: pd.DataFrame, runlogs: dict[str, pd.DataFrame],
                         t: Thresholds) -> list[Check]:
    g = "hard negatives"
    train_runs = set(windows.loc[windows["split"] == "train", "run_id"])
    present: dict[str, set] = {name: set() for name in [*HARD_NEGATIVE_ACTIVITIES, "backup", "exec probes"]}

    probe_runs = events.loc[(events["label_source"] == "probe") & events["run_id"].isin(train_runs), "run_id"]
    present["exec probes"] = set(probe_runs)

    if runlogs:
        claimed = events.loc[events["run_id"].isin(train_runs), ["run_id", "activity_ids"]].explode("activity_ids")
        claimed = set(zip(claimed["run_id"], claimed["activity_ids"], strict=True))
        for run_id, runlog in runlogs.items():
            if run_id not in train_runs:
                continue
            for _, row in runlog.iterrows():
                if (run_id, row["activity_id"]) not in claimed:
                    continue
                name = "backup" if row["activity"] in BACKUP_ACTIVITIES else row["activity"]
                if name in present:
                    present[name].add(run_id)

    table = {name: len(r) for name, r in present.items()}
    if not runlogs:
        return [Check(g, "coverage", "WARN", "pass --runs-dir to check activity coverage; "
                      f"exec probes in {table['exec probes']} training runs", table)]
    weak = [n for n, c in table.items() if c < t.min_hard_negative_runs]
    return [Check(g, "coverage", "WARN" if weak else "PASS",
                  f"present in fewer than {t.min_hard_negative_runs} training runs: {weak}" if weak
                  else "every hard negative appears in enough training runs", table)]


def check_leakage(windows: pd.DataFrame, t: Thresholds) -> list[Check]:
    checks = []
    g = "leakage"
    train = windows[(windows["split"] == "train") & (windows["exclude_recommended"] == 0)]
    if train["is_attack"].nunique() < 2:
        return [Check(g, "single-feature AUC", "WARN", "train split lacks benign or attack windows")]

    y = train["is_attack"]
    scores = {c: auc(train[c], y) for c in FEATURE_COLUMNS if c in train}
    perfect = {c: round(s, 4) for c, s in scores.items() if s >= t.leakage_auc}
    top = dict(sorted(((c, round(s, 4)) for c, s in scores.items() if not np.isnan(s)),
                      key=lambda kv: -kv[1])[:10])
    checks.append(Check(
        g, "single-feature AUC", "WARN" if perfect else "PASS",
        f"features separating classes almost perfectly on their own: {perfect} - check they reflect "
        "behaviour, not an artefact of how the test runs were made" if perfect
        else f"no single feature reaches AUC {t.leakage_auc}", {"top10": top}))

    # Context that must not predict labels: when in the run, and which Pod/node.
    run_start = train.groupby("run_id")["window_start"].transform("min")
    offset = (train["window_start"] - run_start).dt.total_seconds()
    timing = auc(offset, y)
    checks.append(Check(g, "time in run", "WARN" if timing >= 0.9 else "PASS",
                        f"AUC of seconds-since-run-start = {timing:.3f}"
                        + (" - attacks happen at predictable times; vary test timing" if timing >= 0.9 else "")))

    rates = train.groupby("workload")["is_attack"].mean()
    attacked = rates[rates > 0].index.tolist()
    checks.append(Check(g, "workload concentration", "WARN" if len(attacked) == 1 and len(rates) > 1 else "PASS",
                        f"attacks only on {attacked}; the model may learn the workload instead of behaviour"
                        if len(attacked) == 1 and len(rates) > 1 else
                        f"attack windows on {len(attacked)} of {len(rates)} workloads",
                        {k: round(float(v), 4) for k, v in rates.items()}))

    # Identical feature vectors: across splits (memorisation) and with conflicting labels.
    features = [c for c in FEATURE_COLUMNS if c in windows]
    key = pd.util.hash_pandas_object(windows[features], index=False)
    train_keys = set(key[windows["split"] == "train"])
    evaluation = windows["split"].isin(["test", "heldout"]) & (windows["is_attack"] == 1)
    dup = float(key[evaluation].isin(train_keys).mean()) if evaluation.any() else 0.0
    checks.append(Check(g, "train/test duplicates",
                        "WARN" if dup > t.max_cross_split_attack_duplicates else "PASS",
                        f"{dup:.1%} of test/heldout attack windows have a feature vector identical to a "
                        "training window"))

    train_key = key[windows["split"] == "train"]
    labels = windows.loc[windows["split"] == "train", "is_attack"]
    conflicts = pd.DataFrame({"k": train_key, "y": labels}).groupby("k")["y"].nunique()
    n_conflicts = int((conflicts > 1).sum())
    checks.append(Check(g, "conflicting duplicates", "WARN" if n_conflicts else "PASS",
                        f"{n_conflicts} feature vectors labelled both benign and attack in train "
                        "(label noise or features too coarse)" if n_conflicts else "none"))
    return checks


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------

def render(checks: list[Check]) -> str:
    icon = {"PASS": "✅ PASS", "WARN": "⚠️ WARN", "FAIL": "❌ FAIL"}
    totals = {s: sum(c.status == s for c in checks) for s in ("FAIL", "WARN", "PASS")}
    lines = ["# Dataset quality report", "",
             f"**{totals['FAIL']} fail, {totals['WARN']} warn, {totals['PASS']} pass**", ""]
    for group in dict.fromkeys(c.group for c in checks):
        lines += [f"## {group.capitalize()}", "", "| Check | Status | Detail |", "| --- | --- | --- |"]
        for c in (c for c in checks if c.group == group):
            lines.append(f"| {c.name} | {icon[c.status]} | {c.detail.replace('|', '/')} |")
        lines.append("")
    balance = next((c for c in checks if c.name == "attack classes"), None)
    if balance:
        lines += ["## Training data per attack class", "", "| Class | Runs | Windows |", "| --- | --- | --- |"]
        lines += [f"| {cls} | {v['runs']} | {v['windows']} |" for cls, v in balance.data.items()]
        lines.append("")
    return "\n".join(lines)


def run_checks(events: pd.DataFrame, windows: pd.DataFrame, summaries: list[dict],
               runlogs: dict[str, pd.DataFrame], t: Thresholds) -> list[Check]:
    return [
        *check_events(events, t),
        *check_labelling(summaries, runlogs, t),
        *check_windows(windows, t),
        *check_balance(windows, t),
        *check_hard_negatives(events, windows, runlogs, t),
        *check_leakage(windows, t),
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--labelled", default=str(HERE / "data" / "labelled"))
    parser.add_argument("--windows", type=Path, default=HERE / "data" / "features" / "windows.parquet")
    parser.add_argument("--runs-dir", type=Path, help="lab/traffic/runs, for activity coverage checks")
    parser.add_argument("--out", type=Path, default=HERE / "data" / "quality")
    for name, value in asdict(Thresholds()).items():
        parser.add_argument(f"--{name.replace('_', '-')}", type=type(value), default=value)
    args = parser.parse_args()
    thresholds = Thresholds(**{k: getattr(args, k) for k in asdict(Thresholds())})

    parquet = sorted(glob.glob(str(Path(args.labelled) / "*.parquet")))
    if not parquet or not args.windows.exists():
        print("need labelled runs and windows.parquet; run label.py and build_dataset.py first", file=sys.stderr)
        return 2
    events = pd.concat([pd.read_parquet(p) for p in parquet], ignore_index=True)
    summaries = [json.loads(Path(p).read_text()) for p in glob.glob(str(Path(args.labelled) / "*.summary.json"))]
    windows = pd.read_parquet(args.windows)

    runlogs = {}
    if args.runs_dir:
        from eventsio import load_runlog
        for run_id in events["run_id"].unique():
            path = args.runs_dir / run_id / "runlog.jsonl"
            if path.exists():
                runlogs[run_id] = load_runlog(path)

    checks = run_checks(events, windows, summaries, runlogs, thresholds)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "report.md").write_text(render(checks))
    (args.out / "report.json").write_text(json.dumps(
        {"thresholds": asdict(thresholds), "checks": [asdict(c) for c in checks]}, indent=2, default=str))

    for c in checks:
        print(f"{c.status:4}  {c.group:15} {c.name:32} {c.detail[:110]}")
    return 1 if any(c.status == "FAIL" for c in checks) else 0


if __name__ == "__main__":
    sys.exit(main())
