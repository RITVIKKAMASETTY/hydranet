"""Loading HydraNet telemetry exports and run logs into DataFrames."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

import pandas as pd

# telemetry.Event JSON fields (core/telemetry/collector.go) and their defaults.
# Exports omit empty values, so every column is filled in here.
EVENT_COLUMNS: dict[str, object] = {
    "ts": None,
    "source": "",
    "event_type": "",
    "node": "",
    "exec_id": "",
    "parent_exec_id": "",
    "pid": 0,
    "ppid": 0,
    "tid": 0,
    "uid": 0,
    "euid": 0,
    "process_start": None,
    "binary": "",
    "args": "",
    "cwd": "",
    "parent_binary": "",
    "parent_args": "",
    "in_init_tree": False,
    "maybe_exec_probe": False,
    "setuid_binary": False,
    "container_id": "",
    "container": "",
    "image": "",
    "container_start": None,
    "privileged": False,
    "pod": "",
    "namespace": "",
    "pod_uid": "",
    "workload": "",
    "workload_kind": "",
    "exit_status": 0,
    "signal": "",
    "function": "",
    "policy": "",
    "syscall_id": 0,
    "phase": "",
    "file_path": "",
    "file_access": "",
    "protocol": "",
    "src_ip": "",
    "src_port": 0,
    "dst_ip": "",
    "dst_port": 0,
    "dest_class": "",
    "metadata": None,
    "metadata_complete": False,
}

TIME_COLUMNS = ("ts", "process_start", "container_start")
# Go encodes zero time.Time as this value.
GO_ZERO_TIME = "0001-01-01T00:00:00Z"


def iter_jsonl(paths: Iterable[Path]) -> Iterable[dict]:
    for path in paths:
        with Path(path).open(encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    # A file still being written can end in a partial line.
                    continue


def load_events(paths: Iterable[Path]) -> pd.DataFrame:
    return normalize_events(pd.DataFrame.from_records(list(iter_jsonl(paths))))


def normalize_events(frame: pd.DataFrame) -> pd.DataFrame:
    """Give an event frame every telemetry.Event column with proper types."""
    if frame.empty:
        frame = pd.DataFrame(columns=list(EVENT_COLUMNS))
    frame = frame.copy()

    for column, default in EVENT_COLUMNS.items():
        if column not in frame:
            frame[column] = default
        elif default is not None:
            frame[column] = frame[column].fillna(default)

    for column in TIME_COLUMNS:
        values = frame[column].where(frame[column] != GO_ZERO_TIME)
        frame[column] = pd.to_datetime(values, utc=True, errors="coerce", format="ISO8601")

    for column in ("in_init_tree", "maybe_exec_probe", "setuid_binary", "privileged", "metadata_complete"):
        frame[column] = frame[column].astype(bool)
    for column in ("pid", "ppid", "tid", "uid", "euid", "exit_status", "syscall_id", "src_port", "dst_port"):
        frame[column] = pd.to_numeric(frame[column], errors="coerce").fillna(0).astype("int64")

    frame["metadata"] = frame["metadata"].map(
        lambda value: json.dumps(value, sort_keys=True) if isinstance(value, dict)
        else value if isinstance(value, str) else ""
    )

    frame = frame[list(EVENT_COLUMNS)]
    frame = frame.dropna(subset=["ts"]).sort_values("ts", kind="stable").reset_index(drop=True)
    return frame


def load_runlog(path: Path) -> pd.DataFrame:
    frame = pd.DataFrame.from_records(list(iter_jsonl([path])))
    if frame.empty:
        return frame
    for column in ("ts_start", "ts_end"):
        frame[column] = pd.to_datetime(frame[column], utc=True, errors="coerce", format="ISO8601")
    frame["ts_end"] = frame["ts_end"].fillna(frame["ts_start"])
    for column, default in (("commands", None), ("match", None), ("pod", None),
                            ("workload", None), ("container", None), ("technique_id", None)):
        if column not in frame:
            frame[column] = default
    frame["commands"] = frame["commands"].map(lambda v: v if isinstance(v, list) else [])
    frame["match"] = frame["match"].map(lambda v: v if isinstance(v, dict) else None)
    return frame.sort_values("ts_start", kind="stable").reset_index(drop=True)
