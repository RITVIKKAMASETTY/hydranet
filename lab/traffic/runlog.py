"""Run log: the ground-truth record of every activity during a collection run.

Each line is one JSON object describing an activity window. The labeller
(roadmap step 4) joins telemetry events to these entries by time window and
workload/Pod. Benign activities from this generator and authorised test runs
from your own harness use the same format.

Fields
------
run_id         Collection run identifier.
activity_id    Unique id of this activity within the run.
ts_start       RFC 3339 UTC start time (inclusive).
ts_end         RFC 3339 UTC end time (inclusive); null while running.
actor          user_traffic | operator | kubelet | scheduler | test_harness
activity       Short name, e.g. admin_exec_session, rollout_restart.
label          "benign" or one of the attack classes in detection/README.md.
hard_negative  True when benign activity is expected to look suspicious.
namespace      Kubernetes namespace.
workload       Deployment / StatefulSet / CronJob name, when known.
pod            Pod name, when the activity targets one Pod.
container      Container name, when known.
commands       Commands executed, if any (list of strings).
technique_id   MITRE ATT&CK id for test-harness entries (optional).
match          Optional event filter that pins the activity to telemetry,
               used when `commands` cannot identify it (e.g. activity that
               runs inside an existing process). Keys, all optional, ANDed:
                 event_type, binary_regex, args_regex, parent_binary_regex,
                 file_path_regex, dst_ip, dst_port,
                 descendants (bool, default true: also label every process
                 started by a matched process).
status         ok | failed
detail         Free-form notes or error text.
"""

from __future__ import annotations

import json
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

ACTORS = {"user_traffic", "operator", "kubelet", "scheduler", "test_harness"}
MATCH_KEYS = {
    "event_type", "binary_regex", "args_regex", "parent_binary_regex",
    "file_path_regex", "dst_ip", "dst_port", "descendants",
}
LABELS = {
    "benign",
    "rce_shell",
    "secret_access",
    "file_read_traversal",
    "ssrf",
    "discovery",
    "reverse_shell_c2",
    "lateral_movement",
    "exfiltration",
    "persistence",
    "privesc_escape",
    "resource_hijack",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass
class Activity:
    run_id: str
    actor: str
    activity: str
    namespace: str
    label: str = "benign"
    hard_negative: bool = False
    workload: str | None = None
    pod: str | None = None
    container: str | None = None
    commands: list[str] = field(default_factory=list)
    technique_id: str | None = None
    match: dict | None = None
    status: str = "ok"
    detail: str = ""
    activity_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    ts_start: str = field(default_factory=utc_now)
    ts_end: str | None = None

    def validate(self) -> None:
        if self.actor not in ACTORS:
            raise ValueError(f"unknown actor {self.actor!r}")
        if self.label not in LABELS:
            raise ValueError(f"unknown label {self.label!r}")
        if self.status not in {"ok", "failed"}:
            raise ValueError(f"unknown status {self.status!r}")
        if self.match is not None:
            unknown = set(self.match) - MATCH_KEYS
            if unknown or not self.match:
                raise ValueError(f"invalid match keys: {sorted(unknown) or 'empty'}")
        if self.ts_end is not None and self.ts_end < self.ts_start:
            raise ValueError("ts_end precedes ts_start")


class RunLog:
    """Thread-safe append-only JSONL writer."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, activity: Activity) -> None:
        activity.validate()
        line = json.dumps(asdict(activity), sort_keys=True)
        with self._lock, self.path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    def read(self) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open(encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]
