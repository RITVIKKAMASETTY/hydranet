import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from collect import ExportFile, parse_listing, select_files  # noqa: E402
from eventsio import load_events, load_runlog  # noqa: E402
from labeller import label_run, normalize_command  # noqa: E402

T0 = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)
NS = "hydranet-lab"
CLOCK_SKEW = 4.0  # node clocks run 4 s ahead of the generator


def iso(seconds: float, skew: float = 0.0) -> str:
    return (T0 + timedelta(seconds=seconds + skew)).isoformat().replace("+00:00", "Z")


def event(t, event_type, exec_id, *, pod="backend-7d9-abc", workload="backend", parent="",
          binary="", args="", in_init_tree=True, probe=False, **extra):
    row = {
        "ts": iso(t, CLOCK_SKEW), "source": "tetragon", "event_type": event_type, "node": "node-a",
        "exec_id": exec_id, "parent_exec_id": parent, "binary": binary, "args": args,
        "in_init_tree": in_init_tree, "maybe_exec_probe": probe, "pod": pod, "namespace": NS,
        "workload": workload, "container": workload, "container_start": "0001-01-01T00:00:00Z",
    }
    row.update(extra)
    return row


def activity(t0, t1, activity_name, *, actor="operator", label="benign", hard_negative=True,
             workload=None, pod=None, commands=None, match=None, status="ok", aid=None):
    return {
        "run_id": "run-1", "activity_id": aid or f"{activity_name}-{t0}", "actor": actor,
        "activity": activity_name, "label": label, "hard_negative": hard_negative,
        "namespace": NS, "workload": workload, "pod": pod, "container": workload,
        "commands": commands or [], "match": match, "technique_id": None, "status": status,
        "detail": "", "ts_start": iso(t0), "ts_end": iso(t1),
    }


def write_jsonl(path: Path, rows) -> Path:
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return path


@pytest.fixture
def scenario(tmp_path):
    events = [
        # Entrypoint: uvicorn reads .env at startup (normal background).
        event(1, "process_exec", "py", binary="/usr/local/bin/python3.12", args="-m uvicorn app.main:app"),
        event(1.2, "file_access", "py", binary="/usr/local/bin/python3.12", file_path="/app/.env",
              file_access="read"),
        event(2, "net_connect", "py", binary="/usr/local/bin/python3.12", dst_ip="10.43.0.20",
              dst_port=5432, dest_class="cluster"),
        # Operator exec session at t=100: `sh -c cat /app/.env` -> cat child.
        event(100.3, "process_exec", "sh1", binary="/bin/sh", args='-c "cat /app/.env"', in_init_tree=False),
        event(100.4, "process_exec", "cat1", parent="sh1", binary="/bin/cat", args="/app/.env",
              in_init_tree=False),
        event(100.5, "file_access", "cat1", binary="/bin/cat", file_path="/app/.env", file_access="read",
              in_init_tree=False),
        event(100.6, "process_exit", "cat1", binary="/bin/cat", in_init_tree=False),
        # Second command of the session.
        event(104.2, "process_exec", "sh2", binary="/bin/sh", args="-c df -h", in_init_tree=False),
        # Kubelet exec probe on postgres.
        event(150, "process_exec", "probe1", pod="postgres-0", workload="postgres",
              binary="/usr/local/bin/pg_isready", args="-U shop -d shop", in_init_tree=False, probe=True),
        # Worker restart at t=200..240: new entrypoint reads .env.
        event(210, "process_exec", "wpy", pod="worker-5c4-xyz", workload="worker",
              binary="/usr/local/bin/python3.12", args="-m app.worker"),
        event(210.5, "file_access", "wpy", pod="worker-5c4-xyz", workload="worker",
              binary="/usr/local/bin/python3.12", file_path="/app/.env", file_access="read"),
        # Test-harness activity at t=300..320 on the backend, pinned by match.
        event(301, "process_exec", "t1", parent="py", binary="/usr/bin/id", args=""),
        event(301.5, "process_exec", "t2", parent="t1", binary="/usr/bin/uname", args="-a"),
        # Unrelated backend event during the harness window.
        event(305, "net_connect", "py", binary="/usr/local/bin/python3.12", dst_ip="10.43.0.20",
              dst_port=5432, dest_class="cluster"),
        # Another namespace: dropped.
        {**event(100, "process_exec", "other", binary="/bin/sh"), "namespace": "kube-system"},
    ]
    runlog = [
        activity(0, 400, "locust_users", actor="user_traffic", hard_negative=False),
        activity(100, 106, "admin_exec_session", workload="backend", pod="backend-7d9-abc",
                 commands=["cat /app/.env", "df -h"]),
        activity(200, 240, "rollout_restart", workload="worker"),
        activity(300, 320, "test_run", actor="test_harness", label="discovery", hard_negative=False,
                 workload="backend", match={"event_type": "process_exec", "binary_regex": "/usr/bin/id$"}),
    ]
    events_path = write_jsonl(tmp_path / "events-node-a-1.jsonl", events)
    with events_path.open("a") as handle:
        handle.write('{"ts": "2026-12-11T10:')  # partial trailing line from an open file
    runlog_path = write_jsonl(tmp_path / "runlog.jsonl", runlog)
    return load_events([events_path]), load_runlog(runlog_path)


def by_exec(result, exec_id, event_type=None):
    frame = result.events[result.events["exec_id"] == exec_id]
    if event_type:
        frame = frame[frame["event_type"] == event_type]
    return frame


def test_load_events_fills_defaults_and_skips_partial_lines(scenario):
    events, _ = scenario
    assert len(events) == 15
    assert events["container_start"].isna().all()  # Go zero time -> NaT
    assert (events.loc[events["event_type"] == "process_exec", "dst_port"] == 0).all()
    assert events["ts"].is_monotonic_increasing


def test_clock_offset_is_estimated_from_exec_sessions(scenario):
    result = label_run(*scenario, run_id="run-1")
    assert result.clock_offset_seconds == pytest.approx(CLOCK_SKEW + 0.3, abs=0.01)
    assert result.warnings == []


def test_exec_session_tree_is_benign_hard_negative(scenario):
    result = label_run(*scenario, run_id="run-1")
    session = result.events[result.events["exec_id"].isin(["sh1", "cat1", "sh2"])]

    assert len(session) == 5
    assert (session["label"] == "benign").all()
    assert (session["label_source"] == "process_tree").all()
    assert (session["actor"] == "operator").all()
    assert session["hard_negative"].all()


def test_startup_env_read_stays_background(scenario):
    result = label_run(*scenario, run_id="run-1")
    startup = by_exec(result, "py", "file_access")

    assert startup["label"].tolist() == ["benign"]
    assert startup["label_source"].tolist() == ["default"]
    assert not startup["hard_negative"].any()


def test_probes_and_restart_windows(scenario):
    result = label_run(*scenario, run_id="run-1")
    probe = by_exec(result, "probe1")
    restart = by_exec(result, "wpy")

    assert probe["label_source"].tolist() == ["probe"] and probe["hard_negative"].all()
    assert probe["actor"].tolist() == ["kubelet"]
    assert (restart["label_source"] == "window").all() and restart["hard_negative"].all()


def test_match_labels_attack_tree_and_flags_window(scenario):
    result = label_run(*scenario, run_id="run-1")
    attack = result.events[result.events["is_attack"]]

    assert set(attack["exec_id"]) == {"t1", "t2"}  # matched root plus its descendant
    assert (attack["label"] == "discovery").all()
    assert (attack["label_source"] == "event_match").all()
    assert (attack["actor"] == "test_harness").all()
    assert not attack["hard_negative"].any()

    unrelated = result.events[(result.events["exec_id"] == "py") & (result.events["event_type"] == "net_connect")]
    late = unrelated[unrelated["ts"] > pd.Timestamp(iso(300, CLOCK_SKEW))]
    assert late["in_attack_window"].all() and (late["label"] == "benign").all()
    assert result.summary()["in_attack_window_unattributed"] == 1


def test_other_namespaces_are_dropped(scenario):
    result = label_run(*scenario, run_id="run-1")
    assert set(result.events["namespace"]) == {NS}
    assert result.events["event_id"].is_unique


def test_attack_overrides_benign_window(tmp_path, scenario):
    events, runlog = scenario
    overlap = pd.DataFrame([activity(295, 330, "rollout_restart", workload="backend")])
    overlap = load_runlog(write_jsonl(tmp_path / "r2.jsonl", overlap.to_dict("records") + runlog.assign(
        ts_start=runlog["ts_start"].map(lambda t: t.isoformat()),
        ts_end=runlog["ts_end"].map(lambda t: t.isoformat())).to_dict("records")))
    result = label_run(events, overlap, run_id="run-1")

    t1 = by_exec(result, "t1")
    assert t1["label"].tolist() == ["discovery"]
    assert not t1["hard_negative"].any()


def test_missing_commands_produce_warning(tmp_path, scenario):
    events, runlog = scenario
    extra = activity(100, 106, "admin_exec_session", workload="backend", pod="backend-7d9-abc",
                     commands=["cat /app/.env", "ls /nowhere"], aid="extra")
    rows = runlog.assign(ts_start=runlog["ts_start"].map(lambda t: t.isoformat()),
                         ts_end=runlog["ts_end"].map(lambda t: t.isoformat())).to_dict("records")
    result = label_run(events, load_runlog(write_jsonl(tmp_path / "r3.jsonl", rows + [extra])), "run-1")

    assert any("1/2 commands not found" in w for w in result.warnings)


def test_normalize_command():
    assert normalize_command('-c "ls  -la /app"') == "-c ls -la /app"
    assert normalize_command("psql -c 'select 1'") == "psql -c select 1"


def test_collect_selects_overlapping_files():
    listing = "\n".join([
        "/x/events-node-a-1000000000000000000.jsonl 1000000500",  # ended before run
        "/x/events-node-a-1000000600000000000.jsonl 1000002000",  # spans the run
        "/x/events-node-a-1000003000000000000.jsonl 1000003100",  # created after run
        "garbage line",
    ])
    files = parse_listing(listing)
    assert len(files) == 3

    selected = select_files(files, run_start=1000001000, run_end=1000002000, slack=60)
    assert [f.path for f in selected] == ["/x/events-node-a-1000000600000000000.jsonl"]
    assert isinstance(selected[0], ExportFile)


def test_label_cli_writes_parquet_and_summary(tmp_path, scenario):
    import subprocess

    events, runlog = scenario
    run_dir = tmp_path / "run"
    (run_dir / "events" / "node-a").mkdir(parents=True)
    rows = events.assign(ts=events["ts"].map(lambda t: t.isoformat()), container_start=None,
                         process_start=None).to_dict("records")
    write_jsonl(run_dir / "events" / "node-a" / "events-node-a-1.jsonl", rows)
    write_jsonl(run_dir / "runlog.jsonl", runlog.assign(
        ts_start=runlog["ts_start"].map(lambda t: t.isoformat()),
        ts_end=runlog["ts_end"].map(lambda t: t.isoformat())).to_dict("records"))
    (run_dir / "manifest.json").write_text(json.dumps({"run_id": "run-1"}))

    out = tmp_path / "out"
    here = Path(__file__).resolve().parent.parent
    result = subprocess.run([sys.executable, str(here / "label.py"), str(run_dir), "--out", str(out)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr

    labelled = pd.read_parquet(out / "run-1.parquet")
    summary = json.loads((out / "run-1.summary.json").read_text())
    assert len(labelled) == 14
    assert summary["by_label"] == {"benign": 12, "discovery": 2}
    assert list(labelled.loc[labelled["is_attack"], "labels"].map(list)) == [["discovery"], ["discovery"]]
