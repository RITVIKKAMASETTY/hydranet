#!/usr/bin/env python3
"""Write the Python reference outputs that core/detection's Go tests compare against.

    .venv/bin/python make_go_fixture.py      # -> ../../core/detection/testdata/

Writes:
    events.jsonl          synthetic agent events (telemetry.Event JSON), one evaluation run
    baseline.json         novelty baseline fitted on a separate synthetic training run
    expected_windows.json features of every window of the evaluation run (features.py)
    model.txt, policy.json, envelope.json
                          a small model trained on synthetic feature vectors
    expected_scores.json  feature vectors with Python probabilities, envelope scores and decisions

Rerun it whenever features.py, rules.py, envelope.py or model.py change, and
commit the result with the Go change that matches.
"""

from __future__ import annotations

import json
import sys

import numpy as np
import pandas as pd

from common import FEATURE_COLUMNS, HERE
from envelope import Envelope
from model import calibrate, decide, fit, predict_proba

sys.path.insert(0, str(HERE / "tests"))
from test_model import synthetic_windows  # noqa: E402

from build_dataset import build  # noqa: E402  (dataset dir is on sys.path via common)
from eventsio import normalize_events  # noqa: E402

OUT = HERE.parent.parent / "core" / "detection" / "testdata"
T0 = pd.Timestamp("2026-12-11T10:00:00Z")
NS = "shop"


def events_for_run(seed: int, attack: bool) -> list[dict]:
    """Synthetic agent events: a python backend and an nginx frontend Pod."""
    rng = np.random.default_rng(seed)
    out: list[dict] = []

    def ev(t: float, pod: str, workload: str, event_type: str, **extra) -> None:
        row = {"ts": (T0 + pd.Timedelta(seconds=t)).isoformat().replace("+00:00", "Z"),
               "source": "tetragon", "event_type": event_type, "node": "node-a",
               "pod": pod, "namespace": NS, "workload": workload, "container": workload,
               "container_start": (T0 - pd.Timedelta(seconds=30)).isoformat().replace("+00:00", "Z"),
               "in_init_tree": True, "uid": 10001, "euid": 10001, "metadata_complete": True}
        row.update(extra)
        out.append(row)

    be, fe = "backend-7d9-x1", "frontend-5c4-y2"
    ev(0.0, be, "backend", "process_exec", exec_id="b1", parent_exec_id="", binary="/usr/local/bin/python3.12",
       parent_binary="/usr/bin/containerd-shim", args="-m uvicorn app.main:app")
    ev(0.1, fe, "frontend", "process_exec", exec_id="f1", parent_exec_id="", binary="/usr/sbin/nginx",
       parent_binary="/usr/bin/containerd-shim")
    for i in range(int(rng.integers(150, 170))):
        t = 0.5 + i * 0.4 + float(rng.uniform(0, 0.2))
        ev(t, fe, "frontend", "net_accept", exec_id="f1", binary="/usr/sbin/nginx", src_ip="10.244.0.9",
           src_port=40000 + i, dst_ip="10.244.0.5", dst_port=8080, dest_class="cluster", protocol="tcp")
        ev(t + 0.01, fe, "frontend", "file_access", exec_id="f1", binary="/usr/sbin/nginx",
           file_path=f"/usr/share/nginx/html/assets/index-{i % 3:08x}.js", file_access="read")
        ev(t + 0.02, be, "backend", "net_accept", exec_id="b1", binary="/usr/local/bin/python3.12",
           dst_ip="10.244.0.6", dst_port=8000, dest_class="cluster", protocol="tcp")
        ev(t + 0.03, be, "backend", "net_connect", exec_id="b1", binary="/usr/local/bin/python3.12",
           dst_ip="10.96.0.20", dst_port=5432, dest_class="cluster", protocol="tcp")
        if i % 25 == 3:  # upload: `file --mime-type`
            ev(t + 0.05, be, "backend", "process_exec", exec_id=f"bf{i}", parent_exec_id="b1",
               binary="/usr/bin/file", parent_binary="/usr/local/bin/python3.12", args="--mime-type /app/uploads/x")
            ev(t + 0.06, be, "backend", "file_access", exec_id=f"bf{i}", binary="/usr/bin/file",
               file_path=f"/app/uploads/{1000 + i}.png", file_access="read")
            ev(t + 0.07, be, "backend", "process_exit", exec_id=f"bf{i}", binary="/usr/bin/file")
        if i % 40 == 10:  # exec probe
            ev(t + 0.08, be, "backend", "process_exec", exec_id=f"bp{i}", parent_exec_id="", in_init_tree=False,
               maybe_exec_probe=True, binary="/usr/local/bin/python3.12", args="-m app.healthcheck", euid=0)
        if i % 50 == 20:  # an operator's kubectl exec
            ev(t + 0.09, be, "backend", "process_exec", exec_id=f"bo{i}", parent_exec_id="", in_init_tree=False,
               binary="/bin/sh", parent_binary="/usr/bin/runc")
            ev(t + 0.10, be, "backend", "process_exec", exec_id=f"bo{i}c", parent_exec_id=f"bo{i}",
               in_init_tree=False, binary="/bin/ls", parent_binary="/bin/sh")
            ev(t + 0.11, be, "backend", "file_access", exec_id="b1", binary="/usr/local/bin/python3.12",
               file_path="/app/.env", file_access="read")
            # the operator's tool reads .env too, but outside the init tree
            ev(t + 0.12, be, "backend", "file_access", exec_id=f"bo{i}c", in_init_tree=False, binary="/bin/ls",
               parent_binary="/bin/sh", file_path="/app/.env", file_access="read")
    if attack:
        # Feature-shaped activity for the parity test (no real commands involved).
        t = 30.0
        x2 = {"exec_id": "x2", "binary": "/tmp/x", "parent_binary": "/bin/sh"}
        ev(t, be, "backend", "process_exec", exec_id="x1", parent_exec_id="b1", binary="/bin/sh",
           parent_binary="/usr/local/bin/python3.12")
        ev(t + 0.2, be, "backend", "process_exec", exec_id="x2", parent_exec_id="x1", binary="/tmp/x",
           parent_binary="/bin/sh", euid=0, setuid_binary=True)
        ev(t + 0.4, be, "backend", "file_access", **x2, file_path="/etc/cron.d/x",
           file_access="write")
        ev(t + 0.6, be, "backend", "net_connect", **x2, dst_ip="203.0.113.7",
           dst_port=4444, dest_class="world", protocol="tcp")
        ev(t + 0.8, be, "backend", "priv_change", **x2, function="sys_setuid")
        ev(t + 1.0, be, "backend", "syscall", **x2, function="sys_unshare")
        ev(t + 1.1, be, "backend", "syscall", **x2, function="sys_ptrace")
        ev(t + 1.2, be, "backend", "net_connect", **x2, dst_ip="169.254.169.254",
           dst_port=80, dest_class="metadata", protocol="tcp")
        ev(t + 1.3, be, "backend", "file_access", **x2,
           file_path="/var/run/secrets/kubernetes.io/serviceaccount/token", file_access="read")
    return sorted(out, key=lambda r: pd.Timestamp(r["ts"]))


def labelled(rows: list[dict], run_id: str) -> pd.DataFrame:
    frame = normalize_events(pd.DataFrame(rows))
    frame.insert(0, "run_id", run_id)
    frame.insert(0, "event_id", [f"{run_id}:{i}" for i in range(len(frame))])
    frame["label"] = "benign"
    frame["labels"] = [["benign"] for _ in range(len(frame))]
    frame["is_attack"] = False
    frame["in_attack_window"] = False
    frame["hard_negative"] = False
    frame["technique_ids"] = [[] for _ in range(len(frame))]
    frame["activity_ids"] = [[] for _ in range(len(frame))]
    frame["actor"] = "background"
    frame["label_source"] = "default"
    return frame


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    train_rows = events_for_run(1, attack=False)
    eval_rows = events_for_run(2, attack=True)
    events = pd.concat([labelled(train_rows, "train-run"), labelled(eval_rows, "eval-run")], ignore_index=True)
    windows, baseline = build(events, {"train-run": "train", "eval-run": "test"}, set(), 10, 5, 1)

    with (OUT / "events.jsonl").open("w") as handle:
        for row in eval_rows:
            handle.write(json.dumps(row) + "\n")
    workloads: dict[str, dict[str, list[str]]] = {}
    for (wkey, kind), group in baseline.counts.groupby(["wkey", "kind"]):
        workloads.setdefault(wkey, {})[kind] = sorted(group["item"])
    (OUT / "baseline.json").write_text(json.dumps({"workloads": workloads}, indent=1, sort_keys=True))

    ev = windows[windows["run_id"] == "eval-run"].sort_values(["pod", "window_start"])
    expected = [{"namespace": r["namespace"], "pod": r["pod"], "workload": r["workload"],
                 "window_start_unix_ns": int(r["window_start"].value),
                 "features": {c: float(r[c]) for c in FEATURE_COLUMNS}} for _, r in ev.iterrows()]
    (OUT / "expected_windows.json").write_text(json.dumps(expected, indent=1))

    # Model on synthetic feature vectors; workloads match the event fixture's names.
    synthetic = synthetic_windows(seed=3, runs_per_split=(6, 2, 2), windows_per_pod=80)
    synthetic["workload"] = np.where(synthetic["pod"] == "backend-a", "backend", "frontend")
    booster, classes, _ = fit(synthetic)
    envelope = Envelope.fit(synthetic)
    policy = calibrate(synthetic, predict_proba(booster, synthetic), classes, 5, 10, envelope=envelope)
    booster.save_model(str(OUT / "model.txt"), num_iteration=booster.best_iteration or None)
    policy.save(OUT / "policy.json")
    envelope.save(OUT / "envelope.json")

    probe = pd.concat([synthetic[synthetic["split"] == "test"].head(120),
                       synthetic[synthetic["is_attack"] == 1].head(30)], ignore_index=True)
    fixture_windows = ev.assign(split="test").reset_index(drop=True)
    scored = pd.concat([probe, fixture_windows[probe.columns.intersection(fixture_windows.columns)]],
                       ignore_index=True)
    proba = predict_proba(booster, scored)
    decisions = decide(scored, booster, policy, envelope)
    rows = []
    for i in range(len(scored)):
        rows.append({
            "workload": str(scored["workload"].iloc[i]),
            "features": [float(scored[c].iloc[i]) for c in FEATURE_COLUMNS],
            "proba": [float(p) for p in proba[i]],
            "anomaly_score": float(decisions["anomaly_score"].iloc[i]),
            "rule_hits": list(decisions["rule_hits"].iloc[i]),
            "pred_class": str(decisions["pred_class"].iloc[i]),
            "alert": bool(decisions["alert"].iloc[i]),
            "rule_isolate": bool(decisions["rule_isolate"].iloc[i]),
        })
    (OUT / "expected_scores.json").write_text(json.dumps({"classes": classes, "rows": rows}, indent=1))
    print(f"wrote {OUT}: {len(eval_rows)} events, {len(expected)} windows, {len(rows)} scored rows, "
          f"{booster.num_trees()} trees")
    return 0


if __name__ == "__main__":
    sys.exit(main())
