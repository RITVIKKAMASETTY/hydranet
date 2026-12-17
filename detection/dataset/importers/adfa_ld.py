#!/usr/bin/env python3
"""Import ADFA-LD into a syscall-sequence table.

ADFA-LD (Creech & Hu, 2013) holds per-process traces from an Ubuntu 11.04 x86
host: each .txt file is one line of space-separated i386 syscall numbers.

    root/Training_Data_Master/*.txt        normal   -> split train
    root/Validation_Data_Master/*.txt      normal   -> split val
    root/Attack_Data_Master/<Type>_<n>/    attacks  -> split by attack instance

    python -m importers.adfa_ld /data/ADFA-LD --out data/public/adfa_ld

There are no timestamps, processes, files or network details, so ADFA-LD
cannot produce HydraNet's windowed features. It is a sequence dataset: use it
for sequence models over syscall *names* (names, not numbers, are comparable
with x86_64 raw-syscall telemetry), e.g. for pre-training or as an auxiliary
anomaly benchmark.

Attack instances (folders such as Web_Shell_3) are assigned whole to
train/val/test (about 70/15/15 by a hash of the folder name), so traces of
one attack run never appear on both sides.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
SOURCE = "adfa_ld"
_INSTANCE = re.compile(r"^(?P<type>.+?)_(?P<n>\d+)$")


def load_names() -> dict[int, str]:
    data = json.loads((HERE / "syscalls_i386.json").read_text())
    return {int(k): v for k, v in data["names"].items()}


def read_trace(path: Path) -> list[int]:
    return [int(token) for token in path.read_text().split() if token.isdigit()]


def instance_split(instance: str) -> str:
    bucket = int(hashlib.sha1(instance.encode()).hexdigest(), 16) % 100
    return "train" if bucket < 70 else "val" if bucket < 85 else "test"


def collect(root: Path, class_map: dict[str, str | None], names: dict[int, str]) -> pd.DataFrame:
    rows = []

    def add(path: Path, split: str, attack_type: str | None, instance: str | None) -> None:
        calls = read_trace(path)
        label = class_map.get(attack_type) if attack_type else "benign"
        rows.append({
            "trace_id": f"{SOURCE}:{path.parent.name}/{path.stem}",
            "source": SOURCE,
            "split": split,
            "attack_type": attack_type or "normal",
            "attack_instance": instance,
            "label": label if label else ("benign" if not attack_type else "unmapped"),
            "is_attack": bool(attack_type),
            "length": len(calls),
            "syscalls": calls,
            "tokens": [names.get(n, f"unknown_{n}") for n in calls],
        })

    for path in sorted((root / "Training_Data_Master").glob("*.txt")):
        add(path, "train", None, None)
    for path in sorted((root / "Validation_Data_Master").glob("*.txt")):
        add(path, "val", None, None)
    for folder in sorted(p for p in (root / "Attack_Data_Master").glob("*") if p.is_dir()):
        match = _INSTANCE.match(folder.name)
        attack_type = match["type"] if match else folder.name
        split = instance_split(folder.name)
        for path in sorted(folder.glob("*.txt")):
            add(path, split, attack_type, folder.name)

    return pd.DataFrame(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("root", type=Path, help="ADFA-LD root containing *_Data_Master folders")
    parser.add_argument("--out", type=Path, default=HERE.parent / "data" / "public" / "adfa_ld")
    parser.add_argument("--class-map", type=Path, default=HERE / "class_map.json")
    args = parser.parse_args()

    for folder in ("Training_Data_Master", "Validation_Data_Master", "Attack_Data_Master"):
        if not (args.root / folder).is_dir():
            print(f"missing {args.root / folder}", file=sys.stderr)
            return 1

    class_map = json.loads(args.class_map.read_text())["adfa_ld"]
    traces = collect(args.root, class_map, load_names())
    unmapped = sorted(set(traces.loc[traces["label"] == "unmapped", "attack_type"]))
    if unmapped:
        print(f"note: attack types without a HydraNet class (label 'unmapped'): {unmapped}", file=sys.stderr)

    args.out.mkdir(parents=True, exist_ok=True)
    traces.to_parquet(args.out / "traces.parquet", index=False)
    report = {
        "traces": len(traces),
        "by_split": traces.groupby(["split", "label"]).size().unstack(fill_value=0).to_dict("index"),
        "by_attack_type": traces[traces["is_attack"]].groupby("attack_type").size().to_dict(),
        "mean_length": round(float(traces["length"].mean()), 1) if len(traces) else 0,
        "unknown_syscall_numbers": sorted({t for ts in traces["tokens"] for t in ts if t.startswith("unknown_")}),
    }
    (args.out / "import_report.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
