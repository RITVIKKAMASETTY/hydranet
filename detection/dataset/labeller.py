"""Label telemetry events with ground truth from a run log.

How an event gets its label, in order of precedence:

1. **Process tree** - activities that list `commands` (exec sessions) or a
   `match` filter pin root processes or events. Every event of a root
   process and of all its descendants inherits the activity's label.
2. **Probe** - processes Tetragon flags as kubelet exec probes are benign
   hard negatives.
3. **Window** - activities without commands (restarts, Pod deletions,
   backups) attach to every event of the target workload inside their time
   window. They mark benign hard negatives; they never assign attack labels.
4. **Default** - everything else is benign background behaviour.

Events that fall inside a test-harness window on the same workload but are
not attributed to it are flagged `in_attack_window`; training code can drop
them because they may be unlogged side effects of the test.

Clocks: run-log times come from the machine running the generator, event
times from the nodes. The labeller estimates the offset from exec sessions,
whose commands can be found in the telemetry, and shifts every window by it.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

BENIGN = "benign"
DEFAULT_MARGIN = pd.Timedelta(seconds=2)
MAX_OFFSET = pd.Timedelta(seconds=60)
# Activities that attach by time window; extra workloads they also touch.
WINDOW_EXTRA_WORKLOADS = {"postgres-backup": ["postgres"], "manual_backup": ["postgres"]}
JOB_POD_PREFIXES = {"postgres-backup": ("postgres-backup-", "manual-backup-")}

# Higher wins when several benign activities claim the same event.
SOURCE_PRIORITY = {"default": 0, "window": 1, "probe": 2, "event_match": 3, "process_tree": 4}

_QUOTES = re.compile(r"[\"']")
_SPACES = re.compile(r"\s+")


def normalize_command(text: str) -> str:
    return _SPACES.sub(" ", _QUOTES.sub("", text or "")).strip()


@dataclass
class LabelResult:
    events: pd.DataFrame
    clock_offset_seconds: float
    activity_matches: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> dict:
        events = self.events
        attack = events[events["label"] != BENIGN]
        return {
            "events": int(len(events)),
            "clock_offset_seconds": round(self.clock_offset_seconds, 3),
            "by_label": events["label"].value_counts().to_dict(),
            "by_label_source": events["label_source"].value_counts().to_dict(),
            "by_actor": events["actor"].value_counts().to_dict(),
            "hard_negative_events": int(events["hard_negative"].sum()),
            "in_attack_window_unattributed": int(
                (events["in_attack_window"] & (events["label"] == BENIGN)).sum()
            ),
            "attack_events_by_type": attack["event_type"].value_counts().to_dict(),
            "activities_matched": self.activity_matches,
            "warnings": self.warnings,
        }


class Labeller:
    def __init__(self, events: pd.DataFrame, runlog: pd.DataFrame, run_id: str,
                 margin: pd.Timedelta = DEFAULT_MARGIN) -> None:
        self.events = events.reset_index(drop=True).copy()
        self.runlog = runlog
        self.run_id = run_id
        self.margin = margin
        self.warnings: list[str] = []
        self.matches: dict[str, int] = {}

        n = len(self.events)
        self.label = np.full(n, BENIGN, dtype=object)
        self.labels: dict[int, set[str]] = defaultdict(set)  # attack rows only
        self.assignments: list[tuple[np.ndarray, str]] = []  # (row indices, activity_id)
        self.actor = np.full(n, "background", dtype=object)
        self.source = np.full(n, "default", dtype=object)
        self.priority = np.zeros(n, dtype=np.int8)
        self.hard_negative = np.zeros(n, dtype=bool)
        self.attack_window = np.zeros(n, dtype=bool)
        self.attack_rank = np.full(n, np.iinfo(np.int64).max, dtype=np.int64)

        if not self.events["ts"].is_monotonic_increasing:
            raise ValueError("events must be sorted by ts")
        self.ts = self.events["ts"]
        self._ts_ns = self.ts.to_numpy(dtype="datetime64[ns]").view("int64")

        # Pod-level lookups: one key per (namespace, pod).
        keys = self.events["namespace"].astype(str) + "\0" + self.events["pod"].astype(str)
        self._pod_codes, uniques = pd.factorize(keys)
        first = pd.Series(np.arange(n)).groupby(self._pod_codes).first()
        self._pods = pd.DataFrame({
            "namespace": self.events["namespace"].to_numpy()[first.to_numpy()],
            "pod": self.events["pod"].to_numpy()[first.to_numpy()],
            "workload": self.events["workload"].to_numpy()[first.to_numpy()],
        })

        # Only exec events outside the entrypoint tree can be exec-session commands.
        candidates = (self.events["event_type"] == "process_exec") & ~self.events["in_init_tree"]
        self.args_norm = self.events.loc[candidates, "args"].map(normalize_command)
        self._children = self._build_children()
        codes, uniques = pd.factorize(self.events["exec_id"])
        self._exec_codes = codes
        self._exec_lookup = {exec_id: code for code, exec_id in enumerate(uniques) if exec_id}

    # ---- helpers --------------------------------------------------------

    def _build_children(self) -> dict[str, list[str]]:
        execs = self.events[self.events["event_type"] == "process_exec"]
        children: dict[str, list[str]] = defaultdict(list)
        for exec_id, parent in zip(execs["exec_id"], execs["parent_exec_id"], strict=True):
            if exec_id and parent:
                children[parent].append(exec_id)
        return children

    def exec_mask(self, exec_ids: set[str]) -> np.ndarray:
        """Rows whose (non-empty) exec_id is in the given set."""
        codes = [self._exec_lookup[e] for e in exec_ids if e in self._exec_lookup]
        if not codes:
            return np.zeros(len(self._exec_codes), dtype=bool)
        return np.isin(self._exec_codes, np.asarray(codes))

    def descendants(self, roots: set[str]) -> set[str]:
        seen = set(roots)
        stack = list(roots)
        while stack:
            for child in self._children.get(stack.pop(), ()):
                if child not in seen:
                    seen.add(child)
                    stack.append(child)
        return seen

    def target_mask(self, activity: pd.Series, workloads: list[str] | None = None) -> np.ndarray:
        """Events belonging to the activity's Pod or workload(s)."""
        pods = self._pods
        if workloads is None and isinstance(activity.get("pod"), str) and activity["pod"]:
            selected = (pods["pod"] == activity["pod"]).to_numpy()
        else:
            names = workloads or ([activity["workload"]] if isinstance(activity.get("workload"), str) else [])
            selected = (pods["namespace"] == activity["namespace"]).to_numpy().copy()
            if names:
                by_name = np.zeros(len(pods), dtype=bool)
                for name in names:
                    prefixes = JOB_POD_PREFIXES.get(name, (f"{name}-",))
                    by_name |= (pods["workload"] == name).to_numpy()
                    by_name |= pods["pod"].str.startswith(prefixes).to_numpy()
                selected &= by_name
        return selected[self._pod_codes]

    def window_mask(self, activity: pd.Series, offset: pd.Timedelta,
                    margin: pd.Timedelta | None = None) -> np.ndarray:
        margin = self.margin if margin is None else margin
        start = (activity["ts_start"] + offset - margin).value
        end = (activity["ts_end"] + offset + margin).value
        lo = int(np.searchsorted(self._ts_ns, start, side="left"))
        hi = int(np.searchsorted(self._ts_ns, end, side="right"))
        mask = np.zeros(len(self._ts_ns), dtype=bool)
        mask[lo:hi] = True
        return mask

    def command_roots(self, activity: pd.Series, offset: pd.Timedelta,
                      margin: pd.Timedelta | None = None) -> dict[str, pd.Series]:
        """process_exec events of each command, outside the entrypoint tree."""
        base = self.target_mask(activity) & self.window_mask(activity, offset, margin)
        found = {}
        candidates = self.args_norm[base[self.args_norm.index]]
        for command in activity["commands"]:
            wanted = normalize_command(command)
            hits = candidates[candidates.map(lambda args, w=wanted: w in args)]
            if not hits.empty:
                found[command] = self.events.loc[hits.index]
        return found

    def match_rows(self, activity: pd.Series, offset: pd.Timedelta) -> pd.DataFrame:
        spec = activity["match"]
        mask = self.target_mask(activity) & self.window_mask(activity, offset)
        frame = self.events[mask]
        if "event_type" in spec:
            frame = frame[frame["event_type"] == spec["event_type"]]
        for key, column in (("binary_regex", "binary"), ("args_regex", "args"),
                            ("parent_binary_regex", "parent_binary"), ("file_path_regex", "file_path")):
            if key in spec:
                frame = frame[frame[column].str.contains(spec[key], regex=True, na=False)]
        if "dst_ip" in spec:
            frame = frame[frame["dst_ip"] == spec["dst_ip"]]
        if "dst_port" in spec:
            frame = frame[frame["dst_port"] == int(spec["dst_port"])]
        return frame

    # ---- clock offset ---------------------------------------------------

    def estimate_offset(self) -> pd.Timedelta:
        deltas = []
        sessions = self.runlog[self.runlog["commands"].map(len) > 0]
        for _, activity in sessions.iterrows():
            roots = self.command_roots(activity, pd.Timedelta(0), margin=MAX_OFFSET)
            first = activity["commands"][0]
            if first in roots:
                deltas.append((roots[first]["ts"].min() - activity["ts_start"]).total_seconds())
        if not deltas:
            if len(sessions):
                self.warnings.append("no exec session found in telemetry; clock offset assumed 0")
            return pd.Timedelta(0)
        # Commands start slightly after ts_start; the median is robust to stragglers.
        return pd.Timedelta(seconds=float(np.median(deltas)))

    # ---- assignment -----------------------------------------------------

    def _assign(self, mask: np.ndarray, activity: pd.Series, source: str, rank: int) -> int:
        indices = np.flatnonzero(mask)
        if len(indices) == 0:
            return 0
        self.assignments.append((indices, activity["activity_id"]))
        label = activity["label"]

        if label != BENIGN:
            for i in indices:
                self.labels[int(i)].add(label)
            # The earliest attack activity wins the primary label.
            wins = indices[rank < self.attack_rank[indices]]
            self.attack_rank[wins] = rank
            self.label[wins] = label
            self.actor[wins] = activity["actor"]
            self.source[wins] = source
            return len(indices)

        priority = SOURCE_PRIORITY[source]
        wins = indices[(self.label[indices] == BENIGN) & (self.priority[indices] < priority)]
        self.priority[wins] = priority
        self.actor[wins] = activity["actor"]
        self.source[wins] = source
        if activity.get("hard_negative"):
            self.hard_negative[indices] = True
        return len(indices)

    def _activity_id_column(self) -> list[list[str]]:
        column: list[list[str]] = [[] for _ in range(len(self.events))]
        for indices, activity_id in self.assignments:
            for i in indices:
                column[i].append(activity_id)
        return column

    def run(self) -> LabelResult:
        offset = self.estimate_offset()

        # 1. Process trees and explicit matches.
        for rank, activity in self.runlog.iterrows():
            if activity["commands"]:
                roots = self.command_roots(activity, offset)
                missing = [c for c in activity["commands"] if c not in roots]
                if missing and activity["status"] == "ok":
                    self.warnings.append(
                        f"{activity['activity']} {activity['activity_id']}: "
                        f"{len(missing)}/{len(activity['commands'])} commands not found"
                    )
                root_ids = {e for frame in roots.values() for e in frame["exec_id"] if e}
                mask = self.exec_mask(self.descendants(root_ids))
                self.matches[activity["activity_id"]] = self._assign(mask, activity, "process_tree", rank)

            elif activity["match"]:
                rows = self.match_rows(activity, offset)
                mask = self.events.index.isin(rows.index)
                if activity["match"].get("descendants", True):
                    roots = {e for e in rows.loc[rows["event_type"] == "process_exec", "exec_id"] if e}
                    mask |= self.exec_mask(self.descendants(roots))
                count = self._assign(mask, activity, "event_match", rank)
                self.matches[activity["activity_id"]] = count
                if count == 0 and activity["status"] == "ok":
                    self.warnings.append(f"{activity['activity']} {activity['activity_id']}: match found no events")

        # 2. Kubelet exec probes.
        probes = self.events["maybe_exec_probe"].to_numpy() & (self.source == "default")
        self.actor[probes] = "kubelet"
        self.source[probes] = "probe"
        self.priority[probes] = SOURCE_PRIORITY["probe"]
        self.hard_negative[probes] = True

        # 3. Benign windows (restarts, deletions, backups) and attack windows.
        for _, activity in self.runlog.iterrows():
            if activity["actor"] == "user_traffic" or activity["actor"] == "kubelet":
                continue
            if activity["label"] != BENIGN:
                if isinstance(activity.get("workload"), str) or isinstance(activity.get("pod"), str):
                    self.attack_window |= self.target_mask(activity) & self.window_mask(activity, offset)
                continue
            if activity["commands"]:
                continue
            workloads = None
            if isinstance(activity.get("workload"), str):
                workloads = [activity["workload"], *WINDOW_EXTRA_WORKLOADS.get(activity["workload"], [])]
            mask = self.target_mask(activity, workloads) & self.window_mask(activity, offset)
            mask &= self.label == BENIGN
            self.matches[activity["activity_id"]] = self._assign(mask, activity, "window", 10**9)

        labelled = self.events.copy()
        labelled.insert(0, "event_id", [f"{self.run_id}:{i}" for i in range(len(labelled))])
        labelled.insert(1, "run_id", self.run_id)
        labelled["label"] = self.label
        labelled["labels"] = [
            sorted(self.labels[i]) if i in self.labels else [BENIGN] for i in range(len(labelled))
        ]
        labelled["is_attack"] = labelled["label"] != BENIGN
        labelled["actor"] = self.actor
        labelled["label_source"] = self.source
        labelled["hard_negative"] = self.hard_negative & ~labelled["is_attack"].to_numpy()
        labelled["in_attack_window"] = self.attack_window | labelled["is_attack"].to_numpy()
        labelled["activity_ids"] = self._activity_id_column()
        techniques = {
            row["activity_id"]: row["technique_id"]
            for _, row in self.runlog.iterrows()
            if row["label"] != BENIGN and isinstance(row.get("technique_id"), str) and row["technique_id"]
        }
        labelled["technique_ids"] = [
            sorted({techniques[a] for a in ids if a in techniques}) for ids in labelled["activity_ids"]
        ]

        return LabelResult(labelled, offset.total_seconds(), self.matches, self.warnings)


def label_run(events: pd.DataFrame, runlog: pd.DataFrame, run_id: str,
              namespaces: set[str] | None = None,
              margin: pd.Timedelta = DEFAULT_MARGIN) -> LabelResult:
    """Restrict events to the run's namespaces and time span, then label them."""
    if runlog.empty:
        raise ValueError("run log is empty")

    namespaces = namespaces or set(runlog["namespace"].dropna())
    start = runlog["ts_start"].min() - MAX_OFFSET
    end = runlog["ts_end"].max() + MAX_OFFSET
    scoped = events[
        events["namespace"].isin(namespaces) & (events["ts"] >= start) & (events["ts"] <= end)
    ]
    return Labeller(scoped, runlog, run_id, margin).run()
