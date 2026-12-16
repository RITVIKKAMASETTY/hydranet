#!/usr/bin/env python3
"""Train the LightGBM window classifier and calibrate the decision policy.

    .venv/bin/python train.py --windows ../dataset/data/features/windows.parquet --out artifacts/lab

Trains on split "train" (minus exclude_recommended windows), early-stops on
"val", calibrates thresholds on benign "val" windows, and writes:

    model.txt                LightGBM text model (portable, e.g. to Go via leaves)
    policy.json              classes, features, thresholds, window settings
    envelope.json            per-workload benign maxima for the anomaly layer
    baseline.json            normal-behaviour items per workload, for novelty features in
                             the Go detector (from baseline.parquet next to windows.parquet)
    train_info.json          sizes, parameters, warnings
    feature_importance.csv   gain and split counts per feature
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from common import BENIGN, FEATURE_COLUMNS, HERE, load_windows, window_settings
from envelope import Envelope
from model import calibrate, fit, predict_proba


def export_baseline(windows_path: Path, out: Path) -> int:
    """baseline.parquet (wkey, kind, item, n_runs) -> baseline.json for core/detection."""
    source = windows_path.parent / "baseline.parquet"
    if not source.exists():
        return 0
    counts = pd.read_parquet(source)
    workloads: dict[str, dict[str, list[str]]] = {}
    for (wkey, kind), group in counts[counts["n_runs"] > 0].groupby(["wkey", "kind"]):
        workloads.setdefault(str(wkey), {})[str(kind)] = sorted(group["item"].astype(str))
    (out / "baseline.json").write_text(json.dumps({"workloads": workloads}, indent=1, sort_keys=True))
    return len(counts)


def train_benign_only(windows_path: Path, out: Path, target_alert_rate: float) -> dict:
    """Rules + benign envelope, no classifier: usable before any attack runs exist.

    The policy has the single class "benign", so P(attack) is always 0: only
    rules and the envelope alert, and only isolate rules isolate.
    """
    windows = load_windows(windows_path)
    settings = window_settings(windows_path)
    envelope = Envelope.fit(windows)
    policy = calibrate(windows, predict_proba(None, windows), [BENIGN], settings["stride_s"],
                       settings["window_s"], target_alert_rate, envelope)
    out.mkdir(parents=True, exist_ok=True)
    (out / "model.txt").unlink(missing_ok=True)
    (out / "model.txt.gz").unlink(missing_ok=True)
    policy.save(out / "policy.json")
    envelope.save(out / "envelope.json")
    benign = windows[(windows["y_primary"] == BENIGN) & (windows["exclude_recommended"] == 0)]
    info = {"mode": "benign_only", "classes": [BENIGN], "train_windows": int((benign["split"] == "train").sum()),
            "best_iteration": 0, "tau_alert": policy.tau_alert, "tau_isolate": policy.tau_isolate,
            "tau_anomaly": policy.tau_anomaly, "trees": 0, "envelope_workloads": sorted(envelope.limits),
            "baseline_items": export_baseline(windows_path, out), "calibration": policy.calibration,
            "windows": str(windows_path)}
    (out / "train_info.json").write_text(json.dumps(info, indent=2, default=str))
    return info


def train(windows_path: Path, out: Path, seed: int, target_alert_rate: float) -> dict:
    windows = load_windows(windows_path)
    settings = window_settings(windows_path)
    booster, classes, info = fit(windows, seed=seed)
    envelope = Envelope.fit(windows)
    policy = calibrate(windows, predict_proba(booster, windows), classes, settings["stride_s"],
                       settings["window_s"], target_alert_rate, envelope)

    out.mkdir(parents=True, exist_ok=True)
    booster.save_model(str(out / "model.txt"), num_iteration=booster.best_iteration or None)
    policy.save(out / "policy.json")
    envelope.save(out / "envelope.json")
    baseline_items = export_baseline(windows_path, out)
    importance = pd.DataFrame({
        "feature": FEATURE_COLUMNS,
        "gain": booster.feature_importance("gain"),
        "splits": booster.feature_importance("split"),
    }).sort_values("gain", ascending=False)
    importance.to_csv(out / "feature_importance.csv", index=False)
    info.update(classes=classes, tau_alert=policy.tau_alert, tau_isolate=policy.tau_isolate,
                tau_anomaly=policy.tau_anomaly, envelope_workloads=sorted(envelope.limits),
                baseline_items=baseline_items,
                calibration=policy.calibration, windows=str(windows_path), seed=seed,
                trees=booster.num_trees())
    (out / "train_info.json").write_text(json.dumps(info, indent=2, default=str))
    return info


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--windows", type=Path,
                        default=HERE.parent / "dataset" / "data" / "features" / "windows.parquet")
    parser.add_argument("--out", type=Path, default=HERE / "artifacts" / "lab")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--target-alert-rate", type=float, default=0.001)
    parser.add_argument("--benign-only", action="store_true",
                        help="no classifier: rules + benign envelope only (before attack runs exist)")
    args = parser.parse_args()
    try:
        if args.benign_only:
            info = train_benign_only(args.windows, args.out, args.target_alert_rate)
        else:
            info = train(args.windows, args.out, args.seed, args.target_alert_rate)
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    print(json.dumps({k: info[k] for k in ("classes", "train_windows", "best_iteration", "tau_alert",
                                            "tau_isolate", "tau_anomaly", "trees")}, indent=2))
    if "warning" in info:
        print(f"warning: {info['warning']}", file=sys.stderr)
    if "warning" in info["calibration"]:
        print(f"warning: {info['calibration']['warning']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
