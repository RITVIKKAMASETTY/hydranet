import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
import pytest

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

from build_dataset import assign_splits, build  # noqa: E402
from eventsio import load_events, load_runlog  # noqa: E402
from features import FEATURE_COLUMNS, Baseline, enrich, path_category, windowize  # noqa: E402
from labeller import label_run  # noqa: E402

NS = "hydranet-lab"
T0 = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)
PY = "/usr/local/bin/python3.12"


def iso(seconds: float) -> str:
    return (T0 + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def ev(t, event_type, exec_id, *, pod="backend-7d9-abc", workload="backend", parent="", binary="",
       parent_binary="", args="", init=True, **extra):
    return {"ts": iso(t), "event_type": event_type, "exec_id": exec_id, "parent_exec_id": parent,
            "binary": binary, "parent_binary": parent_binary, "args": args, "in_init_tree": init,
            "pod": pod, "namespace": NS, "workload": workload, "node": "node-a",
            "container_start": iso(0), **extra}


def act(t0, t1, name, *, actor="test_harness", label="benign", match=None, technique=None):
    return {"run_id": "x", "activity_id": f"{name}-{t0}", "actor": actor, "activity": name, "label": label,
            "hard_negative": False, "namespace": NS, "workload": "backend", "pod": None, "container": None,
            "commands": [], "match": match, "technique_id": technique, "status": "ok", "detail": "",
            "ts_start": iso(t0), "ts_end": iso(t1)}


def background(extra_binary=None):
    rows = [
        ev(1, "process_exec", "py", binary=PY, args="-m uvicorn app.main:app"),
        ev(1.5, "file_access", "py", binary=PY, file_path="/app/.env", file_access="read"),
        ev(2, "net_connect", "py", binary=PY, dst_ip="10.43.0.20", dst_port=5432, dest_class="cluster"),
        ev(40, "process_exec", "file1", parent="py", binary="/usr/bin/file", parent_binary=PY),
    ]
    if extra_binary:
        rows.append(ev(50, "process_exec", "extra", parent="py", binary=extra_binary, parent_binary=PY))
    return rows


def labelled_run(tmp_path, run_id, events, activities):
    events_path = tmp_path / f"{run_id}-events.jsonl"
    events_path.write_text("".join(json.dumps(e) + "\n" for e in events))
    runlog_path = tmp_path / f"{run_id}-runlog.jsonl"
    runlog_path.write_text("".join(json.dumps({**a, "run_id": run_id}) + "\n" for a in activities))
    return label_run(load_events([events_path]), load_runlog(runlog_path), run_id).events


ATTACK = [
    # App spawns a shell, which runs id (labelled discovery by the harness).
    ev(100, "process_exec", "sh1", parent="py", binary="/bin/sh", parent_binary=PY, args="-c id"),
    ev(100.2, "process_exec", "id1", parent="sh1", binary="/usr/bin/id", parent_binary="/bin/sh"),
    ev(101, "net_connect", "sh1", binary="/bin/sh", dst_ip="203.0.113.7", dst_port=4444, dest_class="world"),
]


@pytest.fixture
def runs(tmp_path):
    traffic = act(0, 200, "locust_users", actor="user_traffic")
    a = labelled_run(tmp_path, "run-a", background(), [traffic])
    b = labelled_run(tmp_path, "run-b", background(extra_binary="/usr/bin/convert"), [traffic])
    c = labelled_run(tmp_path, "run-c", background() + ATTACK, [
        traffic,
        act(99, 103, "test", label="discovery", technique="T1033",
            match={"event_type": "process_exec", "binary_regex": "/bin/sh$", "parent_binary_regex": "python"}),
    ])
    return pd.concat([a, b, c], ignore_index=True)


def test_path_categories():
    assert path_category("/app/.env") == "secret"
    assert path_category("/var/run/secrets/kubernetes.io/serviceaccount/token") == "secret"
    assert path_category("/proc/12/environ") == "secret"
    assert path_category("/etc/passwd") == "account"
    assert path_category("/etc/cron.d/job") == "persistence"
    assert path_category("/usr/share/nginx/html/index.html") == "web_or_code"
    assert path_category("/data/uploads/abc") == "other"
    assert path_category("") == ""


def test_enrich_depth_runtime_and_shell_from_app(runs):
    events = enrich(runs[runs["run_id"] == "run-c"])

    def first(exec_id, column):
        return events.loc[events["exec_id"] == exec_id, column].iloc[0]

    assert first("py", "runtime") == "python"
    assert first("sh1", "depth") == first("py", "depth") + 1
    assert first("id1", "depth") == first("sh1", "depth") + 1
    tokens = set(events["token"])
    assert "process_exec:sh:app" in tokens
    assert "file_access:secret/read:app" in tokens


def test_baseline_is_leave_one_run_out(runs):
    events = enrich(runs)
    baseline = Baseline.fit(events, {"run-a", "run-b"})
    novel = pd.concat([events, baseline.novelty(events)], axis=1)
    execs = novel[novel["event_type"] == "process_exec"].set_index(["run_id", "exec_id"])

    # /usr/bin/file appears in both training runs: seen for each of them.
    assert not execs.loc[("run-a", "file1"), "novel_bin"]
    assert not execs.loc[("run-b", "file1"), "novel_bin"]
    # convert appears only in run-b: novel for run-b itself (leave-one-out).
    assert execs.loc[("run-b", "extra"), "novel_bin"]
    # Test run: known binaries are seen, the attack shell is novel.
    assert not execs.loc[("run-c", "file1"), "novel_bin"]
    assert execs.loc[("run-c", "sh1"), "novel_bin"] and execs.loc[("run-c", "sh1"), "novel_pair"]


def test_windows_cover_each_event_twice_and_label_attacks(runs):
    events = enrich(runs)
    baseline = Baseline.fit(events, {"run-a", "run-b"})
    events = pd.concat([events, baseline.novelty(events)], axis=1)
    windows = windowize(events, window_s=10, stride_s=5)

    run_a = windows[windows["run_id"] == "run-a"]
    assert run_a["n_events"].sum() == 2 * len(runs[runs["run_id"] == "run-a"])
    assert set(FEATURE_COLUMNS) <= set(windows.columns)

    attack = windows[(windows["run_id"] == "run-c") & (windows["is_attack"] == 1)]
    assert len(attack) == 2  # windows starting at 95 s and 100 s
    assert (attack["y_primary"] == "discovery").all()
    assert attack["techniques"].map(list).tolist() == [["T1033"], ["T1033"]]
    assert (attack["n_shell_from_app"] >= 1).all()
    assert (attack["n_dst_world"] == 1).all()
    assert (attack["n_novel_bin"] >= 1).all()
    assert all(t[0].startswith("process_exec") for t in attack["tokens"])

    benign = windows[(windows["run_id"] == "run-c") & (windows["is_attack"] == 0)]
    assert (benign["y_primary"] == "benign").all()
    assert benign["y_labels"].map(list).eq([["benign"]] * len(benign)).all()


def test_min_attack_events_threshold(runs):
    events = enrich(runs)
    events = pd.concat([events, Baseline.fit(events, {"run-a"}).novelty(events)], axis=1)
    assert windowize(events, min_attack_events=3)["is_attack"].sum() == 2  # 3 attack events per window
    assert windowize(events, min_attack_events=4)["is_attack"].sum() == 0


def test_build_moves_heldout_techniques(runs):
    splits = {"run-a": "train", "run-b": "train", "run-c": "test"}
    windows, _ = build(runs, splits, heldout={"T1033"}, window_s=10, stride_s=5, min_attack_events=1)

    assert set(windows.loc[windows["is_attack"] == 1, "split"]) == {"heldout"}
    assert set(windows.loc[(windows["run_id"] == "run-c") & (windows["is_attack"] == 0), "split"]) == {"test"}
    assert windows["window_id"].is_unique


def test_assign_splits():
    runs = [f"run-{i}" for i in range(10)]
    first = assign_splits(runs, {})
    assert first == assign_splits(runs, {})
    assert sorted(first.values()).count("train") == 6
    assert {"val", "test"} <= set(first.values())

    pinned = assign_splits(runs, {"run-3": "test"})
    assert pinned["run-3"] == "test"
    with pytest.raises(ValueError):
        assign_splits(runs, {"run-1": "holdout"})
    assert set(assign_splits(["only"], {}).values()) == {"train"}


def test_build_dataset_cli(tmp_path, runs):
    labelled_dir = tmp_path / "labelled"
    labelled_dir.mkdir()
    for run_id, frame in runs.groupby("run_id"):
        frame.to_parquet(labelled_dir / f"{run_id}.parquet", index=False)
    splits = tmp_path / "splits.json"
    splits.write_text(json.dumps({"run-a": "train", "run-b": "train", "run-c": "test"}))
    out = tmp_path / "features"

    result = subprocess.run(
        [sys.executable, str(HERE / "build_dataset.py"), "--labelled", str(labelled_dir / "*.parquet"),
         "--splits", str(splits), "--out", str(out)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr

    windows = pd.read_parquet(out / "windows.parquet")
    summary = json.loads((out / "summary.json").read_text())
    assert summary["runs"] == {"test": 1, "train": 2}
    assert summary["windows_by_class"]["test"]["discovery"] == 2
    assert set(windows["split"]) == {"train", "test"}
    assert "fewer than 3 training runs" in (out / "dataset_card.md").read_text()
    assert json.loads((out / "features.json").read_text())["feature_columns"] == FEATURE_COLUMNS


def test_since_start_falls_back_to_first_event_when_container_start_missing():
    events = pd.DataFrame({
        "run_id": "r", "event_id": ["a", "b", "c"], "event_type": "file_access", "exec_id": "", "parent_exec_id": "",
        "binary": "/usr/local/bin/python3.12", "parent_binary": "", "args": "", "in_init_tree": True,
        "maybe_exec_probe": False, "pod": "p", "namespace": NS, "workload": "backend", "node": "n",
        "file_path": "/app/.env", "file_access": "read", "dest_class": "", "dst_port": 0, "function": "",
        "ts": pd.to_datetime([iso(10), iso(20), iso(30)], utc=True).as_unit("ns"),
        # microsecond unit with a missing value, as in real labelled parquet files
        "container_start": pd.to_datetime([None, iso(0), None], utc=True).as_unit("us"),
    })
    enriched = enrich(events)
    assert enriched["since_start_s"].tolist() == [0.0, 20.0, 20.0]
