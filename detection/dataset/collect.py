#!/usr/bin/env python3
"""Copy a run's telemetry exports from every HydraNet agent.

Each agent writes events-<node>-<unix-nanos>.jsonl files under EXPORT_DIR on
its node. This copies the files that overlap the run's time span into
<run_dir>/events/<node>/.

    python collect.py ../../lab/traffic/runs/<run_id>
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

FILE_PATTERN = re.compile(r"events-(?P<node>.+)-(?P<nanos>\d+)\.jsonl$")
SLACK_SECONDS = 120


@dataclass(frozen=True)
class ExportFile:
    path: str
    created: float  # unix seconds, from the file name
    modified: float  # unix seconds, from stat


def parse_listing(listing: str) -> list[ExportFile]:
    """Parse `<path> <mtime>` lines."""
    files = []
    for line in listing.splitlines():
        parts = line.rsplit(" ", 1)
        if len(parts) != 2 or not parts[1].isdigit():
            continue
        match = FILE_PATTERN.search(parts[0])
        if match:
            files.append(ExportFile(parts[0], int(match["nanos"]) / 1e9, float(parts[1])))
    return files


def select_files(files: list[ExportFile], run_start: float, run_end: float,
                 slack: float = SLACK_SECONDS) -> list[ExportFile]:
    """Files whose lifetime [created, modified] overlaps the run."""
    return [
        f for f in files
        if f.created <= run_end + slack and f.modified >= run_start - slack
    ]


def kubectl(*args: str, timeout: int = 300) -> str:
    result = subprocess.run(["kubectl", *args], capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"kubectl {shlex.join(args)}: {result.stderr.strip()[:300]}")
    return result.stdout


def to_unix(timestamp: str) -> float:
    return datetime.fromisoformat(timestamp.replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--namespace", default="hydranet-system")
    parser.add_argument("--selector", default="app.kubernetes.io/name=hydranet-agent")
    parser.add_argument("--container", default="hydranet")
    parser.add_argument("--export-path", default="/var/lib/hydranet/export")
    args = parser.parse_args()

    manifest = json.loads((args.run_dir / "manifest.json").read_text())
    run_start = to_unix(manifest["ts_start"])
    run_end = to_unix(manifest.get("ts_end") or manifest["ts_start"]) + 5

    pods = json.loads(kubectl("-n", args.namespace, "get", "pods", "-l", args.selector, "-o", "json"))
    if not pods["items"]:
        print(f"no agent pods match {args.selector} in {args.namespace}", file=sys.stderr)
        return 1

    copied = []
    for pod in pods["items"]:
        name = pod["metadata"]["name"]
        node = pod["spec"].get("nodeName", "unknown")
        listing = kubectl(
            "-n", args.namespace, "exec", name, "-c", args.container, "--", "sh", "-c",
            f'for f in {shlex.quote(args.export_path)}/events-*.jsonl; do '
            f'[ -e "$f" ] && echo "$f $(stat -c %Y "$f")"; done; true',
        )
        selected = select_files(parse_listing(listing), run_start, run_end)
        target = args.run_dir / "events" / node
        target.mkdir(parents=True, exist_ok=True)

        for export in selected:
            local = target / Path(export.path).name
            kubectl("-n", args.namespace, "cp", "-c", args.container,
                    f"{name}:{export.path}", str(local), timeout=900)
            copied.append({"node": node, "pod": name, "file": str(local.relative_to(args.run_dir)),
                           "bytes": local.stat().st_size})
        print(f"{node}: {len(selected)} file(s) from {name}")

    (args.run_dir / "events" / "collect.json").write_text(json.dumps(
        {"collected_at": datetime.now(timezone.utc).isoformat(), "files": copied}, indent=2
    ))
    total = sum(f["bytes"] for f in copied)
    print(f"collected {len(copied)} file(s), {total / 1e6:.1f} MB -> {args.run_dir / 'events'}")
    return 0 if copied else 1


if __name__ == "__main__":
    sys.exit(main())
