"""Shared helpers: dataset imports, loading events and windows, window settings."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
DATASET_DIR = HERE.parent / "dataset"
sys.path.insert(0, str(DATASET_DIR))

from features import BENIGN, CLASS_PRIORITY, EVENT_COLUMNS, FEATURE_COLUMNS  # noqa: E402

__all__ = ["BENIGN", "CLASS_PRIORITY", "FEATURE_COLUMNS", "KEYS", "load_events", "load_windows", "window_settings"]

# One Pod instance within one run. The UID separates Pods that reuse a name, for
# example after a StatefulSet restart, as in the live detector.
KEYS = ["run_id", "namespace", "pod", "pod_uid"]


def _require(frame: pd.DataFrame, columns: list[str], path: Path) -> None:
    missing = [c for c in columns if c not in frame.columns]
    if missing:
        raise SystemExit(f"{path}: missing columns {missing}; rebuild with dataset/build_dataset.py")


def load_events(path: Path) -> pd.DataFrame:
    """The event stream: sorted by Pod, then time."""
    events = pd.read_parquet(path)
    _require(events, [*EVENT_COLUMNS, "split"], path)
    events["ts"] = pd.to_datetime(events["ts"], utc=True)
    return events.sort_values([*KEYS, "ts"], kind="stable").reset_index(drop=True)


def load_windows(path: Path) -> pd.DataFrame:
    windows = pd.read_parquet(path)
    _require(windows, [*FEATURE_COLUMNS, "y_primary", "is_attack", "split", "window_start"], path)
    windows["window_start"] = pd.to_datetime(windows["window_start"], utc=True)
    if "window_end" in windows:
        windows["window_end"] = pd.to_datetime(windows["window_end"], utc=True)
    for column, default in (("exclude_recommended", 0), ("any_hard_negative", 0)):
        if column not in windows:
            windows[column] = default
    return windows


def window_settings(windows_path: Path) -> dict:
    """window_s and stride_s from the features.json written next to windows.parquet."""
    meta = windows_path.parent / "features.json"
    settings = json.loads(meta.read_text()) if meta.exists() else {}
    return {"window_s": int(settings.get("window_s", 5)), "stride_s": int(settings.get("stride_s", 1))}
