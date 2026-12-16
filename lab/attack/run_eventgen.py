#!/usr/bin/env python3
"""Drive the external Falco event-generator against the lab cluster and record
labelled attack runs for HydraNet's dataset.

The attack actions are performed by falcosecurity/event-generator (a maintained,
public detection-testing tool). This script only:
  - deploys that image into the lab namespace with an action selector per class,
  - times each phase, and
  - writes a runlog.jsonl + manifest.json in the same schema the benign traffic
    generator uses, so collect.py / label.py / build_dataset.py handle it unchanged.

It authors no exploit payloads of its own.

    python run_eventgen.py --runs 4 --seconds 80 --replicas 2

Each run cycles every class in actions.json. Assign runs to splits afterwards in
detection/dataset/data/splits-lab.json (keep each run wholly in one split).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
IMAGE = "falcosecurity/event-generator:latest"
NAMESPACE = "hydranet-lab"


def kubectl(*args: str, check: bool = True, timeout: int = 120) -> str:
    r = subprocess.run(["kubectl", "--context", "hydranet", *args],
                       capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {r.stderr.strip()[:300]}")
    return r.stdout


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def deployment_manifest(name: str, selector: str, replicas: int) -> dict:
    return {
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": name, "namespace": NAMESPACE,
                     "labels": {"app": name, "hydranet-attack": "true"}},
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": {"app": name}},
            "template": {
                "metadata": {"labels": {"app": name, "hydranet-attack": "true"}},
                "spec": {
                    "terminationGracePeriodSeconds": 0,
                    "containers": [{
                        "name": "eventgen", "image": IMAGE, "imagePullPolicy": "Never",
                        "args": ["run", selector, "--loop", "--sleep", "2s"],
                    }],
                },
            },
        },
    }


def pods_for(app: str) -> list[str]:
    out = kubectl("-n", NAMESPACE, "get", "pods", "-l", f"app={app}",
                  "-o", "jsonpath={.items[*].metadata.name}")
    return [p for p in out.split() if p]


def wait_running(app: str, replicas: int, timeout: int = 90) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = kubectl("-n", NAMESPACE, "get", "pods", "-l", f"app={app}",
                      "-o", "jsonpath={.items[*].status.phase}")
        phases = out.split()
        if len(phases) >= replicas and all(p == "Running" for p in phases):
            return
        time.sleep(2)
    raise RuntimeError(f"{app}: pods not Running within {timeout}s (phases={phases})")


def run_once(run_id: str, seed: int, classes: dict, seconds: int, replicas: int,
             out_dir: Path) -> dict:
    run_dir = out_dir / run_id
    (run_dir).mkdir(parents=True, exist_ok=True)
    runlog = run_dir / "runlog.jsonl"
    ts_run_start = now()
    activities = []

    with runlog.open("w") as log:
        for cls, spec in classes.items():
            app = f"attack-{cls.replace('_', '-')}-{uuid.uuid4().hex[:6]}"
            manifest = deployment_manifest(app, spec["selector"], replicas)
            r = subprocess.run(["kubectl", "--context", "hydranet", "apply", "-f", "-"],
                               input=json.dumps(manifest), capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                raise RuntimeError(f"apply {app}: {r.stderr.strip()[:300]}")
            wait_running(app, replicas)
            ts_start = now()
            print(f"  {cls}: {app} running, {seconds}s ...", flush=True)
            time.sleep(seconds)
            ts_end = now()
            pod_names = pods_for(app)
            for pod in pod_names:
                entry = {
                    "activity": f"eventgen_{cls}",
                    "activity_id": uuid.uuid4().hex[:12],
                    "actor": "attacker",
                    "commands": [],
                    "container": "eventgen",
                    "detail": spec["detail"],
                    "hard_negative": False,
                    "label": cls,
                    "match": {"descendants": True},
                    "namespace": NAMESPACE,
                    "pod": pod,
                    "run_id": run_id,
                    "status": "ok",
                    "technique_id": spec["technique_id"],
                    "ts_end": ts_end,
                    "ts_start": ts_start,
                    "workload": app,
                }
                log.write(json.dumps(entry) + "\n")
                activities.append(entry)
            kubectl("-n", NAMESPACE, "delete", "deployment", app, "--wait=false", check=False)

    ts_run_end = now()
    manifest = {
        "run_id": run_id, "seed": seed, "target": "kubernetes", "namespace": NAMESPACE,
        "attack_source": "falcosecurity/event-generator", "adversarial": True,
        "ts_start": ts_run_start, "ts_end": ts_run_end,
        "classes": {c: s["technique_id"] for c, s in classes.items()},
        "replicas": replicas, "seconds_per_class": seconds,
        "activities": {"total": len(activities)},
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print(f"run {run_id}: {len(activities)} pod-activities -> {run_dir}", flush=True)
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runs", type=int, default=4)
    ap.add_argument("--seconds", type=int, default=80)
    ap.add_argument("--replicas", type=int, default=2)
    ap.add_argument("--out", type=Path, default=HERE / "runs")
    ap.add_argument("--seed0", type=int, default=201)
    args = ap.parse_args()

    classes = json.loads((HERE / "actions.json").read_text())["classes"]
    for i in range(args.runs):
        seed = args.seed0 + i
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{seed}"
        print(f"=== attack run {i+1}/{args.runs}: {run_id} ===", flush=True)
        run_once(run_id, seed, classes, args.seconds, args.replicas, args.out)
        time.sleep(5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
