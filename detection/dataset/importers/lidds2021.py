#!/usr/bin/env python3
"""Import LID-DS 2021 recordings into HydraNet's labelled-event schema.

LID-DS 2021 (https://github.com/LID-DS/LID-DS) records containerised
applications with sysdig. Each recording is a zip holding <name>.sc (syscalls),
<name>.json (metadata), .pcap and .res, under training/, validation/ and test/*/.

    python -m importers.lidds2021 /data/LID-DS-2021 --out data/public/lidds2021

Only the syscalls HydraNet's Tetragon policies also capture are kept, mapped to
the same event types (process_exec/exit, file_access, net_connect/accept,
priv_change, syscall), so the result can go through build_dataset.py and
quality.py unchanged.

What the mapping cannot provide (document this in any model card):
- no Kubernetes context: namespace "lidds2021", Pod = recording, workload = scenario;
- `in_init_tree` is unknown and set to true for every process;
- labels are time-based: in exploit recordings every event at or after the
  first exploit time gets the scenario's class (label_source "exploit_time"),
  including normal traffic that continues during the attack. Treat these
  labels as noisier than the lab's process-tree labels;
- LID-DS puts every exploit recording under test/. The default
  --split-mode by-recording re-splits recordings 70/15/15 so a supervised
  model sees attacks in training; --split-mode original keeps LID-DS's split.

The .sc line format (timestamp_ns uid pid process tid syscall direction
params...) comes from the LID-DS loader. Parameter text formats (paths,
socket tuples, flags) are parsed tolerantly; the per-scenario summary reports
how many events yielded each field, so check it on first use.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import ipaddress
import json
import re
import sys
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from eventsio import EVENT_COLUMNS, normalize_events  # noqa: E402

HERE = Path(__file__).resolve().parent
NAMESPACE = "lidds2021"
SOURCE = "lidds2021"

EXEC = {"execve", "execveat"}
EXIT = {"procexit", "exit_group"}
OPEN = {"open", "openat", "openat2", "creat"}
CONNECT = {"connect"}
ACCEPT = {"accept", "accept4"}
PRIV = {"setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid", "setfsuid", "setfsgid", "capset"}
OTHER = {"unshare", "setns", "mount", "ptrace", "memfd_create", "finit_module", "init_module", "bpf"}
KEPT = EXEC | EXIT | OPEN | CONNECT | ACCEPT | PRIV | OTHER

_FD_PATH = re.compile(r"<f>([^)\s]+)\)")
_NAMED_PATH = re.compile(r"\b(?:name|path|filename)=(/\S+?)(?:\(|\s|$)")
_TUPLE = re.compile(r"([0-9a-fA-F:.]+?):(\d+)->([0-9a-fA-F:.]+?):(\d+)")
_PARAM = re.compile(r"\b(\w+)=(\S+)")
_WRITE_FLAGS = re.compile(r"O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND")


@dataclass
class ScLine:
    ts_ns: int
    uid: int
    pid: int
    process: str
    tid: int
    syscall: str
    direction: str
    params: str


def parse_line(line: str) -> ScLine | None:
    parts = line.rstrip("\n").split(" ", 7)
    if len(parts) < 7:
        return None
    try:
        return ScLine(int(parts[0]), int(parts[1]), int(parts[2]), parts[3], int(parts[4]),
                      parts[5], parts[6], parts[7] if len(parts) > 7 else "")
    except ValueError:
        return None


def params_dict(text: str) -> dict[str, str]:
    return {k: v for k, v in _PARAM.findall(text)}


def extract_path(params: str) -> str:
    match = _FD_PATH.search(params) or _NAMED_PATH.search(params)
    return match.group(1) if match else ""


def extract_tuple(params: str) -> tuple[str, int, str, int] | None:
    match = _TUPLE.search(params)
    if not match:
        return None
    return match.group(1), int(match.group(2)), match.group(3), int(match.group(4))


def dest_class(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if addr.is_loopback:
        return "loopback"
    if str(addr) == "169.254.169.254":
        return "metadata"
    if addr.is_link_local:
        return "link_local"
    if addr.is_private:
        return "private"
    if addr.is_global:
        return "world"
    return "unknown"


@dataclass
class Stats:
    lines: int = 0
    kept: int = 0
    by_type: dict[str, int] = field(default_factory=dict)
    file_with_path: int = 0
    file_total: int = 0
    net_with_tuple: int = 0
    net_total: int = 0

    def add(self, event_type: str) -> None:
        self.kept += 1
        self.by_type[event_type] = self.by_type.get(event_type, 0) + 1


class RecordingConverter:
    """Converts one recording's syscall stream into event rows."""

    def __init__(self, recording: str, scenario: str, container_start: pd.Timestamp | None) -> None:
        self.recording = recording
        self.scenario = scenario
        self.container_start = container_start
        self.current_exec: dict[int, str] = {}  # pid -> exec_id
        self.binary: dict[int, str] = {}  # pid -> binary
        self.process: dict[int, str] = {}  # pid -> last seen process name
        self.exec_count = 0
        self.stats = Stats()

    def exec_id(self, pid: int) -> str:
        return self.current_exec.get(pid, f"{self.recording}:{pid}:0")

    def base(self, line: ScLine, event_type: str) -> dict:
        return {
            "ts": pd.Timestamp(line.ts_ns, unit="ns", tz="UTC"),
            "source": SOURCE, "event_type": event_type, "node": NAMESPACE,
            "exec_id": self.exec_id(line.pid), "parent_exec_id": "",
            "pid": line.pid, "tid": line.tid, "uid": line.uid, "euid": line.uid,
            "binary": self.binary.get(line.pid, line.process), "args": "",
            "in_init_tree": True, "maybe_exec_probe": False,
            "pod": self.recording, "namespace": NAMESPACE, "workload": self.scenario,
            "container": self.scenario, "container_start": self.container_start,
            "metadata_complete": True,
        }

    def convert(self, lines: Iterator[str]) -> list[dict]:
        rows = []
        for raw in lines:
            self.stats.lines += 1
            line = parse_line(raw)
            if line is None:
                continue
            if line.syscall not in KEPT:
                self.process.setdefault(line.pid, line.process)
                continue
            # Results (paths, tuples, new exec) are on the exit event ('<');
            # privilege and namespace calls are recorded once, on entry.
            on_exit = line.syscall in EXEC | OPEN | CONNECT | ACCEPT
            if (on_exit and line.direction != "<") or (not on_exit and line.direction == "<"):
                continue
            row = self.convert_line(line)
            self.process.setdefault(line.pid, line.process)
            if row is not None:
                self.stats.add(row["event_type"])
                rows.append(row)
        return rows

    def convert_line(self, line: ScLine) -> dict | None:
        params = params_dict(line.params)

        if line.syscall in EXEC:
            if params.get("res", "0").startswith("-"):
                return None  # failed exec
            parent_pid = int(params["ptid"]) if params.get("ptid", "").isdigit() else 0
            # The exit event is emitted by the new image; its pid= param is authoritative.
            if params.get("pid", "").isdigit():
                line.pid = int(params["pid"])
            self.exec_count += 1
            exec_id = f"{self.recording}:{line.pid}:{self.exec_count}"
            # Parents that started before the recording get the synthetic ":0" exec id.
            parent = self.exec_id(parent_pid) if parent_pid else ""
            binary = params.get("exe", line.process)
            self.current_exec[line.pid] = exec_id
            self.binary[line.pid] = binary
            row = self.base(line, "process_exec")
            row.update(exec_id=exec_id, parent_exec_id=parent, binary=binary,
                       args=params.get("args", ""), ppid=parent_pid,
                       parent_binary=self.binary.get(parent_pid, self.process.get(parent_pid, "")))
            return row

        if line.syscall in EXIT:
            row = self.base(line, "process_exit")
            self.current_exec.pop(line.pid, None)
            return row

        if line.syscall in OPEN:
            self.stats.file_total += 1
            path = extract_path(line.params)
            if not path:
                return None
            self.stats.file_with_path += 1
            row = self.base(line, "file_access")
            row.update(file_path=path,
                       file_access="write" if _WRITE_FLAGS.search(params.get("flags", "")) else "read")
            return row

        if line.syscall in CONNECT | ACCEPT:
            self.stats.net_total += 1
            parsed = extract_tuple(line.params)
            if parsed is None:
                return None
            self.stats.net_with_tuple += 1
            src_ip, src_port, dst_ip, dst_port = parsed
            if line.syscall in ACCEPT:  # remote peer is the source
                row = self.base(line, "net_accept")
                peer = src_ip
            else:
                row = self.base(line, "net_connect")
                peer = dst_ip
            row.update(protocol="tcp", src_ip=src_ip, src_port=src_port, dst_ip=dst_ip, dst_port=dst_port,
                       dest_class=dest_class(peer))
            return row

        event_type = "priv_change" if line.syscall in PRIV else "syscall"
        row = self.base(line, event_type)
        row.update(function=f"sys_{line.syscall}", metadata=json.dumps({"params": line.params[:200]}))
        return row


def load_metadata(archive: zipfile.ZipFile, name: str) -> dict:
    # LID-DS writes Python-style quotes; its own loader swaps them the same way.
    text = archive.read(f"{name}.json").decode("utf-8").replace("'", '"')
    return json.loads(text)


def exploit_start(metadata: dict) -> pd.Timestamp | None:
    if not metadata.get("exploit"):
        return None
    times = [t.get("absolute") for t in metadata.get("time", {}).get("exploit", []) if t.get("absolute")]
    return pd.Timestamp(min(times), unit="s", tz="UTC") if times else None


def convert_recording(path: Path, scenario: str, class_map: dict[str, str | None]) -> tuple[pd.DataFrame, dict]:
    name = path.stem
    with zipfile.ZipFile(path) as archive:
        metadata = load_metadata(archive, name)
        ready = metadata.get("time", {}).get("container_ready", {}).get("absolute")
        container_start = pd.Timestamp(ready, unit="s", tz="UTC") if ready else None
        converter = RecordingConverter(name, scenario, container_start)
        with archive.open(f"{name}.sc") as handle:
            rows = converter.convert(io.TextIOWrapper(handle, encoding="utf-8", errors="replace"))

    frame = normalize_events(pd.DataFrame(rows)) if rows else pd.DataFrame(columns=list(EVENT_COLUMNS))
    start = exploit_start(metadata)
    label = class_map.get(scenario) if start is not None else None
    info = {"recording": name, "exploit": bool(metadata.get("exploit")), "label": label,
            "exploit_start": str(start) if start is not None else None, **converter.stats.__dict__}
    if frame.empty:
        return frame, info

    attack = (frame["ts"] >= start).to_numpy() if label else None
    frame["label"] = "benign"
    frame["is_attack"] = False
    frame["label_source"] = "default"
    frame["in_attack_window"] = False
    if start is not None:
        after = frame["ts"] >= start
        frame["in_attack_window"] = after
        if label:
            frame.loc[attack, "label"] = label
            frame.loc[attack, "is_attack"] = True
            frame.loc[attack, "label_source"] = "exploit_time"
    frame["actor"] = frame["is_attack"].map({True: "test_harness", False: "background"})
    frame["labels"] = frame["label"].map(lambda v: [v])
    frame["hard_negative"] = False
    frame["activity_ids"] = [[] for _ in range(len(frame))]
    frame["technique_ids"] = [[scenario] if a else [] for a in frame["is_attack"]]
    return frame, info


def split_of(path: Path, root: Path) -> str:
    """The split LID-DS itself assigns: training/, validation/, test/*/."""
    part = path.relative_to(root).parts[1]
    return {"training": "train", "validation": "val", "test": "test"}.get(part, "test")


def recording_split(run_id: str) -> str:
    """About 70/15/15 by a hash of the recording, independent of LID-DS's folders."""
    bucket = int(hashlib.sha1(run_id.encode()).hexdigest(), 16) % 100
    return "train" if bucket < 70 else "val" if bucket < 85 else "test"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("root", type=Path, help="LID-DS 2021 root with one folder per scenario")
    parser.add_argument("--out", type=Path, default=HERE.parent / "data" / "public" / "lidds2021")
    parser.add_argument("--class-map", type=Path, default=HERE / "class_map.json")
    parser.add_argument("--scenario", action="append", help="only these scenarios (repeatable)")
    parser.add_argument("--limit", type=int, default=0, help="max recordings per scenario and split (testing)")
    parser.add_argument("--split-mode", choices=("by-recording", "original"), default="by-recording",
                        help="by-recording (default): hash each recording into train/val/test, so exploit "
                             "recordings reach training; original: keep LID-DS folders, where every exploit "
                             "recording is under test/ (comparable with published anomaly-detection results)")
    args = parser.parse_args()

    class_map = json.loads(args.class_map.read_text())["lidds2021"]
    scenarios = sorted(p for p in args.root.iterdir() if p.is_dir() and not p.name.startswith("."))
    if args.scenario:
        scenarios = [p for p in scenarios if p.name in set(args.scenario)]
    unmapped = [p.name for p in scenarios if p.name not in class_map]
    if unmapped:
        print(f"warning: scenarios missing from {args.class_map.name}, attacks kept as benign-window only: "
              f"{unmapped}", file=sys.stderr)

    args.out.mkdir(parents=True, exist_ok=True)
    splits: dict[str, str] = {}
    report = {}
    for scenario in scenarios:
        zips = sorted(scenario.glob("training/*.zip")) + sorted(scenario.glob("validation/*.zip")) + \
            sorted(scenario.glob("test/*/*.zip"))
        if args.limit:
            per_split: dict[str, int] = {}
            limited = []
            for z in zips:
                s = split_of(z, args.root)
                if per_split.get(s, 0) < args.limit:
                    per_split[s] = per_split.get(s, 0) + 1
                    limited.append(z)
            zips = limited

        frames, infos = [], []
        for path in zips:
            frame, info = convert_recording(path, scenario.name, class_map)
            run_id = f"{SOURCE}:{scenario.name}:{path.stem}"
            splits[run_id] = split_of(path, args.root) if args.split_mode == "original" else recording_split(run_id)
            info["original_split"] = split_of(path, args.root)
            info["split"] = splits[run_id]
            infos.append(info)
            if not frame.empty:
                frame.insert(0, "run_id", run_id)
                frame.insert(0, "event_id", [f"{run_id}:{i}" for i in range(len(frame))])
                frames.append(frame)

        if frames:
            pd.concat(frames, ignore_index=True).to_parquet(args.out / f"{scenario.name}.parquet", index=False)
        files = sum(i["file_total"] for i in infos)
        nets = sum(i["net_total"] for i in infos)
        report[scenario.name] = {
            "recordings": len(infos),
            "exploit_recordings": sum(i["exploit"] for i in infos),
            "exploit_recordings_by_split": {s: sum(i["exploit"] for i in infos if i["split"] == s)
                                            for s in ("train", "val", "test")},
            "label": class_map.get(scenario.name),
            "events_kept": sum(i["kept"] for i in infos),
            "lines_read": sum(i["lines"] for i in infos),
            "file_events_with_path": f"{sum(i['file_with_path'] for i in infos)}/{files}",
            "net_events_with_address": f"{sum(i['net_with_tuple'] for i in infos)}/{nets}",
        }
        print(f"{scenario.name}: {json.dumps(report[scenario.name])}")

    (args.out / "splits.json").write_text(json.dumps(splits, indent=2))
    (args.out / "import_report.json").write_text(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
