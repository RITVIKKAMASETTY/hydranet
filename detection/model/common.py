"""Shared helpers: dataset imports, window loading, window settings."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
DATASET_DIR = HERE.parent / "dataset"
sys.path.insert(0, str(DATASET_DIR))

from features import BENIGN, CLASS_PRIORITY, FEATURE_COLUMNS  # noqa: E402

__all__ = ["BENIGN", "CLASS_PRIORITY", "FEATURE_COLUMNS", "KEYS", "load_windows", "window_settings"]

KEYS = ["run_id", "namespace", "pod"]


def load_windows(path: Path) -> pd.DataFrame:
    windows = pd.read_parquet(path)
    missing = [c for c in FEATURE_COLUMNS + ["y_primary", "is_attack", "split", "window_start"]
               if c not in windows.columns]
    if missing:
        raise SystemExit(f"{path}: missing columns {missing}; rebuild with dataset/build_dataset.py")
    windows["window_start"] = pd.to_datetime(windows["window_start"], utc=True)
    if "window_end" in windows:
        windows["window_end"] = pd.to_datetime(windows["window_end"], utc=True)
    for column, default in (("exclude_recommended", 0), ("any_hard_negative", 0)):
        if column not in windows:
            windows[column] = default
    if "techniques" not in windows:
        windows["techniques"] = [[] for _ in range(len(windows))]
    return windows


def window_settings(windows_path: Path) -> dict:
    """window_s and stride_s from the features.json written next to windows.parquet."""
    meta = windows_path.parent / "features.json"
    settings = json.loads(meta.read_text()) if meta.exists() else {}
    return {"window_s": int(settings.get("window_s", 10)), "stride_s": int(settings.get("stride_s", 5))}
