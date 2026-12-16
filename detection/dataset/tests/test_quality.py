import json
import subprocess
import sys
from pathlib import Path

import pandas as pd
import pytest

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

from build_dataset import build  # noqa: E402
from quality import Thresholds, auc, check_events, check_labelling, run_checks  # noqa: E402
from test_features import ATTACK, act, background, labelled_run  # noqa: E402

SPLITS = {"run-a": "train", "run-b": "train", "run-c": "train", "run-d": "test"}
DISCOVERY = act(99, 103, "test", label="discovery", technique="T1033",
                match={"event_type": "process_exec", "binary_regex": "/bin/sh$", "parent_binary_regex": "python"})


@pytest.fixture
def dataset(tmp_path):
    traffic = act(0, 200, "locust_users", actor="user_traffic")
    runs = pd.concat([
        labelled_run(tmp_path, "run-a", background(), [traffic]),
        labelled_run(tmp_path, "run-b", background("/usr/bin/convert"), [traffic]),
        labelled_run(tmp_path, "run-c", background() + ATTACK, [traffic, DISCOVERY]),
        labelled_run(tmp_path, "run-d", background() + ATTACK, [traffic, DISCOVERY]),
    ], ignore_index=True)
    windows, _ = build(runs, SPLITS, set(), 10, 5, 1)
    summaries = [{"run_id": r, "clock_offset_seconds": 0.0, "warnings": [],
                  "activities_matched": {"test-99": 2}} for r in SPLITS]
    return runs, windows, summaries


def by_name(checks):
    return {c.name: c for c in checks}


def test_auc():
    y = pd.Series([0, 0, 1, 1])
    assert auc(pd.Series([0.1, 0.2, 0.8, 0.9]), y) == 1.0
    assert auc(pd.Series([0.9, 0.8, 0.2, 0.1]), y) == 1.0  # symmetric
    assert auc(pd.Series([1, 1, 1, 1]), y) == 0.5
    assert pd.isna(auc(pd.Series([1, 2]), pd.Series([0, 0])))


def test_clean_dataset_has_no_failures(dataset):
    runs, windows, summaries = dataset
    checks = by_name(run_checks(runs, windows, summaries, {}, Thresholds()))

    assert not [c for c in checks.values() if c.status == "FAIL"]
    assert checks["label consistency"].status == "PASS"
    assert checks["split integrity"].status == "PASS"
    assert checks["feature sanity"].status == "PASS"
    # Small fixture: far below the volume targets.
    assert checks["benign runs"].status == "WARN"
    assert checks["attack classes"].status == "WARN"
    assert checks["attack classes"].data["discovery"]["runs"] == 1
    assert checks["attack classes"].data["privesc_escape"]["runs"] == 0


def test_label_inconsistency_fails(dataset):
    runs, _, _ = dataset
    broken = runs.copy()
    broken.loc[broken.index[0], "is_attack"] = True
    check = by_name(check_events(broken, Thresholds()))["label consistency"]
    assert check.status == "FAIL" and "is_attack" in check.detail


def test_duplicate_event_ids_fail(dataset):
    runs, _, _ = dataset
    broken = pd.concat([runs, runs.iloc[:1]], ignore_index=True)
    assert by_name(check_events(broken, Thresholds()))["schema"].status == "FAIL"


def test_orphans_ignore_container_runtime_parents(dataset):
    runs, _, _ = dataset
    extra = runs.iloc[:2].copy()
    extra["event_type"] = "process_exec"
    extra["exec_id"] = ["orphan-child", "session-root"]
    extra["parent_exec_id"] = ["never-recorded", "runc-parent"]
    extra["parent_binary"] = ["/usr/local/bin/python3.12", "/usr/bin/runc"]
    extra["event_id"] = ["x:1", "x:2"]
    check = by_name(check_events(pd.concat([runs, extra], ignore_index=True), Thresholds()))
    fraction = check["process tree completeness"].data["orphan_fraction"]
    assert 0 < fraction < 0.5  # only the python child counts


def test_split_leak_and_heldout_leak_fail(dataset):
    runs, windows, summaries = dataset
    leaked = windows.copy()
    leaked.loc[leaked.index[0], "run_id"] = "run-d"  # a test run now also has a train window
    assert by_name(run_checks(runs, leaked, summaries, {}, Thresholds()))["split integrity"].status == "FAIL"

    held = windows.copy()
    attack_test = held.index[(held["split"] == "test") & (held["is_attack"] == 1)]
    held.loc[attack_test, "split"] = "heldout"  # T1033 held out but still in train
    assert by_name(run_checks(runs, held, summaries, {}, Thresholds()))["held-out techniques"].status == "FAIL"


def test_nan_feature_fails(dataset):
    runs, windows, summaries = dataset
    broken = windows.copy()
    broken["frac_novel"] = broken["frac_novel"].astype(float)
    broken.loc[broken.index[0], "frac_novel"] = float("nan")
    assert by_name(run_checks(runs, broken, summaries, {}, Thresholds()))["feature sanity"].status == "FAIL"


def test_leakage_warnings(dataset):
    runs, windows, summaries = dataset
    checks = by_name(run_checks(runs, windows, summaries, {}, Thresholds()))

    # In this tiny fixture an app-spawned shell only ever appears in attacks.
    assert checks["single-feature AUC"].status == "WARN"
    assert "n_shell_from_app" in checks["single-feature AUC"].detail
    assert checks["workload concentration"].status == "PASS"  # single workload in fixture
    assert checks["train/test duplicates"].status in {"PASS", "WARN"}


def test_unmatched_attack_activity_fails(dataset):
    _, _, summaries = dataset
    runlog = pd.DataFrame([{**DISCOVERY, "run_id": "run-c", "activity_id": "lost-1"}])
    checks = by_name(check_labelling(summaries, {"run-c": runlog}, Thresholds()))
    assert checks["activities found in telemetry"].status == "FAIL"


def test_quality_cli(tmp_path, dataset):
    runs, windows, summaries = dataset
    labelled = tmp_path / "labelled"
    labelled.mkdir()
    for run_id, frame in runs.groupby("run_id"):
        frame.to_parquet(labelled / f"{run_id}.parquet", index=False)
    for summary in summaries:
        (labelled / f"{summary['run_id']}.summary.json").write_text(json.dumps(summary))
    windows_path = tmp_path / "windows.parquet"
    windows.to_parquet(windows_path, index=False)
    out = tmp_path / "quality"

    result = subprocess.run(
        [sys.executable, str(HERE / "quality.py"), "--labelled", str(labelled), "--windows", str(windows_path),
         "--out", str(out), "--min-benign-runs", "2"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    report = (out / "report.md").read_text()
    assert "# Dataset quality report" in report and "Training data per attack class" in report
    data = json.loads((out / "report.json").read_text())
    assert data["thresholds"]["min_benign_runs"] == 2
    assert any(c["name"] == "benign runs" and c["status"] == "PASS" for c in data["checks"])
