"""Benign envelope: the anomaly layer for attacks the classifier never saw.

For each workload, it records the largest value of each *behavioural*
feature across benign training windows. A window's score is how far it goes
beyond that envelope, summed over features and scaled by (1 + benign max).
Its explanation lists those features.

Volume features driven by user load (events, file reads, accepts, cluster
connections, distinct paths) are left out, so traffic peaks do not look
anomalous. The classifier still uses them.

Workloads with fewer than MIN_WINDOWS benign windows use the envelope pooled
over all workloads.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

from common import BENIGN

ENVELOPE_FEATURES = [
    "n_exec", "n_priv", "n_ns_ops", "n_ptrace", "n_memfd", "n_kernel_ops",
    "n_distinct_binaries", "n_exec_outside_init", "n_shell_exec", "n_shell_from_app", "n_exec_by_shell",
    "n_network_tool_exec", "n_exec_from_temp", "n_exec_outside_system_dirs", "n_exec_root", "n_setuid_exec",
    "max_depth", "n_secret_access", "n_secret_access_by_shell", "n_account_access", "n_history_access",
    "n_persistence_write", "n_web_or_code_write", "n_dst_world", "n_dst_metadata", "n_dst_private", "n_dst_link_local",
    "n_distinct_dst_ports", "n_connect_outside_init",
    "n_novel_bin", "n_novel_pair", "n_novel_path", "n_novel_dest",
]
MIN_WINDOWS = 50
POOLED = "*"


@dataclass
class Envelope:
    limits: dict[str, dict[str, float]] = field(default_factory=dict)  # workload -> feature -> benign max

    @classmethod
    def fit(cls, windows: pd.DataFrame) -> Envelope:
        benign = windows[(windows["split"] == "train") & (windows["y_primary"] == BENIGN)
                         & (windows["exclude_recommended"] == 0)]
        limits = {POOLED: benign[ENVELOPE_FEATURES].max().fillna(0).astype(float).to_dict()}
        if "workload" in benign:
            for workload, group in benign.groupby("workload"):
                if len(group) >= MIN_WINDOWS:
                    limits[str(workload)] = group[ENVELOPE_FEATURES].max().astype(float).to_dict()
        return cls(limits)

    def _limit_matrix(self, windows: pd.DataFrame) -> np.ndarray:
        pooled = np.array([self.limits[POOLED][f] for f in ENVELOPE_FEATURES])
        out = np.tile(pooled, (len(windows), 1))
        if "workload" in windows:
            workloads = windows["workload"].astype(str).to_numpy()
            for workload, limits in self.limits.items():
                if workload == POOLED:
                    continue
                rows = workloads == workload
                if rows.any():
                    out[rows] = [limits[f] for f in ENVELOPE_FEATURES]
        return out

    def excess(self, windows: pd.DataFrame) -> np.ndarray:
        values = windows[ENVELOPE_FEATURES].to_numpy(dtype=float)
        limits = self._limit_matrix(windows)
        return np.clip(values - limits, 0, None) / (1 + limits)

    def score(self, windows: pd.DataFrame) -> np.ndarray:
        return self.excess(windows).sum(axis=1) if len(windows) else np.zeros(0)

    def explain(self, windows: pd.DataFrame, top: int = 3) -> list[str]:
        if len(windows) == 0:
            return []
        excess = self.excess(windows)
        values = windows[ENVELOPE_FEATURES].to_numpy(dtype=float)
        limits = self._limit_matrix(windows)
        out = []
        for row in range(len(windows)):
            order = [j for j in np.argsort(excess[row])[::-1][:top] if excess[row, j] > 0]
            out.append("anomaly: " + ", ".join(
                f"{ENVELOPE_FEATURES[j]}={values[row, j]:g} > benign max {limits[row, j]:g}" for j in order))
        return out

    def save(self, path: Path) -> None:
        path.write_text(json.dumps({"features": ENVELOPE_FEATURES, "limits": self.limits}, indent=2))

    @classmethod
    def load(cls, path: Path) -> Envelope:
        return cls(json.loads(path.read_text())["limits"])
