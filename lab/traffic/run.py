#!/usr/bin/env python3
"""Run one benign data-collection run: user traffic plus operations.

Examples
--------
    # Against the cluster (port-forwards the frontend automatically)
    python run.py --target kubernetes --duration 3600

    # Local smoke test against `docker compose` in ../
    python run.py --target compose --duration 300

Output in runs/<run_id>/:
    config.json     sampled traffic and operations settings (from --seed)
    manifest.json   run metadata and summary
    runlog.jsonl    ground-truth activity log for the labeller
    locust*.csv     request statistics, locust.log
    ops.log         operations generator log
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import json
import logging
import os
import random
import signal
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from config import sample_config
from ops import ComposeExecutor, KubectlExecutor, OpsGenerator
from runlog import Activity, RunLog, utc_now

HERE = Path(__file__).resolve().parent
LAB = HERE.parent

log = logging.getLogger("run")


class PortForward:
    """Keeps `kubectl port-forward` running.

    A port-forward to a Service pins one Pod and exits when that Pod goes
    away, as it does on rollout restarts and Pod deletions during a run.
    This restarts it until stopped.
    """

    def __init__(self, command: list[str]) -> None:
        self.command = command
        self.process: subprocess.Popen | None = None
        self.restarts = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="port-forward", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            self.process = subprocess.Popen(self.command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.process.wait()
            if not self._stop.is_set():
                self.restarts += 1
                log.info("port-forward exited (code %s); restarting", self.process.returncode)
                self._stop.wait(1)

    def terminate(self) -> None:
        self._stop.set()
        if self.process and self.process.poll() is None:
            self.process.terminate()

    def wait(self, timeout: float | None = None) -> None:
        if self.process:
            self.process.wait(timeout=timeout)
        self._thread.join(timeout=timeout)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_http(url: str, timeout: float = 60) -> None:
    import urllib.request

    deadline = time.monotonic() + timeout
    while True:
        try:
            with urllib.request.urlopen(url, timeout=3):
                return
        except OSError:
            if time.monotonic() > deadline:
                raise RuntimeError(f"{url} not reachable after {timeout:.0f}s") from None
            time.sleep(1)


def git_commit() -> str | None:
    result = subprocess.run(
        ["git", "-C", str(LAB), "rev-parse", "HEAD"], capture_output=True, text=True
    )
    return result.stdout.strip() or None


def locust_totals(prefix: Path) -> dict:
    stats = Path(f"{prefix}_stats.csv")
    if not stats.exists():
        return {}
    with stats.open(newline="") as handle:
        for row in csv.DictReader(handle):
            if row.get("Name") == "Aggregated":
                return {
                    "requests": int(row["Request Count"]),
                    "failures": int(row["Failure Count"]),
                    "median_ms": float(row["Median Response Time"] or 0),
                }
    return {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", choices=["kubernetes", "compose"], default="kubernetes")
    parser.add_argument("--duration", type=int, default=3600, help="seconds")
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--namespace", default="hydranet-lab")
    parser.add_argument("--host", help="frontend URL; default: port-forward (kubernetes) or :8080 (compose)")
    parser.add_argument("--fresh-start", action="store_true", help="restart all workloads first to record startup")
    parser.add_argument("--no-ops", action="store_true", help="user traffic only")
    parser.add_argument("--ops-speedup", type=float, default=1.0,
                        help="divide operations intervals and warm-up (for smoke tests)")
    parser.add_argument("--runs-dir", type=Path, default=HERE / "runs")
    parser.add_argument("--compose-file", default=str(LAB / "docker-compose.yml"))
    args = parser.parse_args()

    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(1, 2**31)
    started = datetime.now(timezone.utc)
    run_id = f"{started:%Y%m%dT%H%M%SZ}-{seed}"
    run_dir = args.runs_dir / run_id
    run_dir.mkdir(parents=True)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        handlers=[logging.StreamHandler(), logging.FileHandler(run_dir / "ops.log")],
    )

    config = sample_config(seed, args.duration)
    if args.ops_speedup != 1.0:
        config = dataclasses.replace(config, ops=dataclasses.replace(config.ops, **{
            f.name: max(1, int(getattr(config.ops, f.name) / args.ops_speedup))
            if getattr(config.ops, f.name) else 0
            for f in dataclasses.fields(config.ops)
        }))
    (run_dir / "config.json").write_text(config.to_json())
    runlog = RunLog(run_dir / "runlog.jsonl")

    if args.target == "kubernetes":
        executor = KubectlExecutor(args.namespace)
    else:
        executor = ComposeExecutor(args.compose_file)

    background: list[PortForward] = []
    host = args.host
    if host is None and args.target == "kubernetes":
        port = free_port()
        forward = PortForward(["kubectl", "-n", args.namespace, "port-forward", "svc/frontend", f"{port}:80"])
        forward.start()
        background.append(forward)
        host = f"http://127.0.0.1:{port}"
    host = host or "http://localhost:8080"
    wait_http(f"{host}/nginx-health")

    manifest = {
        "run_id": run_id,
        "seed": seed,
        "target": args.target,
        "namespace": executor.namespace,
        "host": host,
        "duration_seconds": args.duration,
        "ops_speedup": args.ops_speedup,
        "git_commit": git_commit(),
        "ts_start": utc_now(),
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    log.info("run %s started (seed %d, %ds) -> %s", run_id, seed, args.duration, run_dir)

    ops = OpsGenerator(executor, runlog, run_id, config.ops, seed)

    if args.fresh_start:
        for workload in ("postgres", "backend", "worker", "frontend"):
            record = Activity(run_id=run_id, actor="operator", activity="fresh_start_restart",
                              namespace=executor.namespace, workload=workload, hard_negative=True)
            try:
                executor.restart(workload)
            except Exception as exc:
                record.status, record.detail = "failed", str(exc)[:500]
            record.ts_end = utc_now()
            runlog.write(record)
        wait_http(f"{host}/nginx-health", timeout=180)

    traffic = Activity(run_id=run_id, actor="user_traffic", activity="locust_users",
                       namespace=executor.namespace, detail=f"peak_users={config.traffic.peak_users}")
    probes = Activity(run_id=run_id, actor="kubelet", activity="probes",
                      namespace=executor.namespace, hard_negative=True,
                      detail="exec/http readiness and liveness probes")

    env = dict(os.environ, HYDRANET_RUN_CONFIG=str(run_dir / "config.json"))
    with (run_dir / "locust.log").open("w") as locust_log:
        locust = subprocess.Popen(
            [sys.executable, "-m", "locust", "-f", str(HERE / "locustfile.py"), "--headless",
             "--host", host, "--csv", str(run_dir / "locust"), "--only-summary"],
            env=env, cwd=HERE, stdout=locust_log, stderr=subprocess.STDOUT,
        )

        ops_thread = threading.Thread(
            target=ops.run, args=(args.duration,), name="ops", daemon=True
        )
        if not args.no_ops:
            ops_thread.start()

        interrupted = False

        def on_signal(*_):
            nonlocal interrupted
            interrupted = True
            locust.send_signal(signal.SIGINT)
            ops.stop()

        signal.signal(signal.SIGINT, on_signal)
        signal.signal(signal.SIGTERM, on_signal)

        try:
            locust.wait(timeout=args.duration + 120)
        except subprocess.TimeoutExpired:
            locust.terminate()
            locust.wait(timeout=30)

        ops.stop()
        if ops_thread.is_alive():
            ops_thread.join(timeout=600)

    for activity in (traffic, probes):
        if activity is probes and args.target != "kubernetes":
            continue
        activity.ts_end = utc_now()
        if activity is traffic and locust.returncode not in (0, 1):
            activity.status, activity.detail = "failed", f"locust exited {locust.returncode}"
        runlog.write(activity)

    if isinstance(executor, KubectlExecutor):
        run_start = manifest["ts_start"]
        try:
            for job in executor.scheduled_jobs():
                if not job["start"] or job["start"] < run_start[:19]:
                    continue
                runlog.write(Activity(
                    run_id=run_id, actor="scheduler", activity="scheduled_backup",
                    namespace=executor.namespace, workload="postgres-backup",
                    hard_negative=True, ts_start=job["start"], ts_end=job["end"] or utc_now(),
                    status="ok" if job["succeeded"] else "failed", detail=f"job {job['name']}",
                ))
        except Exception as exc:
            log.warning("could not list scheduled jobs: %s", exc)

    for process in background:
        process.terminate()

    entries = runlog.read()
    ts_end = utc_now()
    wall = (datetime.fromisoformat(ts_end.replace("Z", "+00:00"))
            - datetime.fromisoformat(manifest["ts_start"].replace("Z", "+00:00"))).total_seconds()
    # Wall time far beyond the planned duration means the host stalled or slept
    # (the monotonic clock pauses during sleep): telemetry has gaps.
    host_stalled = wall > args.duration * 1.2 + 120
    if host_stalled:
        log.warning("run took %.0fs for a %ds plan: the host probably slept; expect telemetry gaps "
                    "(record under `caffeinate -i`)", wall, args.duration)
    manifest.update(
        ts_end=ts_end,
        wall_seconds=round(wall, 1),
        host_stalled=host_stalled,
        interrupted=interrupted,
        locust_exit_code=locust.returncode,
        port_forward_restarts=sum(p.restarts for p in background),
        traffic=locust_totals(run_dir / "locust"),
        activities={
            "total": len(entries),
            "failed": sum(e["status"] == "failed" for e in entries),
            "by_activity": {
                name: sum(e["activity"] == name for e in entries)
                for name in sorted({e["activity"] for e in entries})
            },
        },
    )
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    log.info("run %s finished: %s", run_id, json.dumps(manifest["activities"]))
    log.info("traffic: %s", json.dumps(manifest["traffic"]))
    return 0 if not interrupted else 130


if __name__ == "__main__":
    sys.exit(main())
