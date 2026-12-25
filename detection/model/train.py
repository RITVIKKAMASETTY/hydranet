#!/usr/bin/env python3
"""Train the sequence model on benign events and calibrate the decision policy.

    .venv/bin/python train.py --data ../dataset/data/features --out artifacts/lab

Uses Pods that were never attacked: split "train" to fit, "val" to stop early,
both to set the thresholds. Attacks are never read; evaluate.py uses them to measure.
``--base`` fine-tunes an existing model on this dataset instead of starting
from scratch. Writes:

    model.json               GRU weights and vocabulary, read by core/detection
    policy.json              severity settings, thresholds, features, window settings
    envelope.json            per-workload benign maxima for the anomaly layer
    baseline.json            normal-behaviour items per workload, for novelty features in
                             the Go detector (from baseline.parquet)
    train_info.json          sizes, losses, warnings
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from common import HERE, load_events, load_windows, window_settings
from envelope import Envelope
from model import benign_streams, calibrate
from seqmodel import SequenceModel, fit


def export_baseline(data: Path, out: Path) -> int:
    """baseline.parquet (wkey, kind, item, n_runs) -> baseline.json for core/detection."""
    source = data / "baseline.parquet"
    if not source.exists():
        return 0
    counts = pd.read_parquet(source)
    workloads: dict[str, dict[str, list[str]]] = {}
    for (wkey, kind), group in counts[counts["n_runs"] > 0].groupby(["wkey", "kind"]):
        workloads.setdefault(str(wkey), {})[str(kind)] = sorted(group["item"].astype(str))
    (out / "baseline.json").write_text(json.dumps({"workloads": workloads}, indent=1, sort_keys=True))
    return len(counts)


def train(data: Path, out: Path, seed: int = 7, target_alert_rate: float = 0.001,
          epochs: int | None = None, base: Path | None = None) -> dict:
    events, windows = load_events(data / "events.parquet"), load_windows(data / "windows.parquet")
    settings = window_settings(data / "windows.parquet")
    model = fit(benign_streams(events, "train"), benign_streams(events, "val"),
                seed=seed, epochs=epochs, init=SequenceModel.load(base) if base else None)
    envelope = Envelope.fit(windows)
    policy = calibrate(events, windows, model, envelope, settings["stride_s"], settings["window_s"], target_alert_rate)

    out.mkdir(parents=True, exist_ok=True)
    model.save(out / "model.json")
    policy.save(out / "policy.json")
    envelope.save(out / "envelope.json")
    info = {**model.info, "event_types": len(model.vocab), "surprise_floor": policy.surprise_floor,
            "tau_event": policy.tau_event, "tau_alert": policy.tau_alert, "tau_isolate": policy.tau_isolate, "tau_anomaly": policy.tau_anomaly, "calibration": policy.calibration,
            "envelope_workloads": sorted(envelope.limits), "baseline_items": export_baseline(data, out),
            "base": str(base) if base else None, "data": str(data)}
    (out / "train_info.json").write_text(json.dumps(info, indent=2))
    return info


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=HERE.parent / "dataset" / "data" / "features",
                        help="output folder of build_dataset.py")
    parser.add_argument("--out", type=Path, default=HERE / "artifacts" / "lab")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--epochs", type=int, help="at most; training stops earlier once it no longer improves")
    parser.add_argument("--target-alert-rate", type=float, default=0.001)
    parser.add_argument("--base", type=Path, help="model.json to fine-tune")
    args = parser.parse_args()
    try:
        info = train(args.data, args.out, args.seed, args.target_alert_rate, args.epochs, args.base)
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    print(json.dumps({k: info[k] for k in ("train_sequences", "distinct_sequences", "event_types", "parameters",
                                           "best_epoch", "val_loss", "surprise_floor", "tau_event", "tau_alert",
                                           "tau_isolate", "tau_anomaly")}, indent=2))
    if "warning" in info["calibration"]:
        print(f"warning: {info['calibration']['warning']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
