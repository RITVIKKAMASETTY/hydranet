"""Tests on synthetic *feature vectors* (numbers only), not on telemetry."""

import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

from common import BENIGN, FEATURE_COLUMNS  # noqa: E402
from evaluate import evaluate, f1_table, incident_ids  # noqa: E402
from envelope import Envelope  # noqa: E402
from model import Policy, calibrate, decide, fit, predict_proba, previous_score  # noqa: E402
from rules import RULES, apply_rules  # noqa: E402

T0 = pd.Timestamp("2026-12-11T10:00:00Z")

# Feature bumps that make each synthetic class separable.
SIGNATURES = {
    "rce_shell": {"n_exec": 3, "n_shell_exec": 1, "n_exec_by_shell": 2, "n_novel_bin": 2, "n_novel_pair": 2},
    "secret_access": {"n_secret_access": 2, "n_novel_path": 2, "n_file": 4},
    "discovery": {"n_distinct_paths": 40, "n_file": 60, "n_novel_path": 30},
    "exfiltration": {"n_connect": 6, "n_dst_world": 6, "n_novel_dest": 3, "n_distinct_dst_ips": 2},
}


def window_row(rng, run, pod, k, split, label=BENIGN, hard=False):
    row = dict.fromkeys(FEATURE_COLUMNS, 0)
    row.update(n_events=int(rng.poisson(30)), n_file=int(rng.poisson(8)), n_accept=int(rng.poisson(5)),
               n_connect=int(rng.poisson(2)), n_dst_cluster=int(rng.poisson(2)), n_distinct_paths=int(rng.poisson(4)),
               n_distinct_dst_ips=1, rt_python=1, min_since_start_s=600 + 5 * k, max_depth=1)
    if hard:
        row.update(n_exec=1, n_exec_probe=1, n_distinct_binaries=1)
    if label != BENIGN:
        for key, value in SIGNATURES[label].items():
            row[key] = row[key] + value + int(rng.poisson(1))
    row["n_events"] += sum(row[c] for c in ("n_exec", "n_file", "n_connect"))
    row.update(run_id=run, namespace="lab", pod=pod, window_start=T0 + pd.Timedelta(seconds=5 * k),
               window_end=T0 + pd.Timedelta(seconds=5 * k + 10), split=split, y_primary=label,
               is_attack=int(label != BENIGN), techniques=[f"T-{label}"] if label != BENIGN else [],
               exclude_recommended=0, any_hard_negative=int(hard), window_id=f"{run}:{pod}:{k}")
    return row


def synthetic_windows(seed=0, runs_per_split=(8, 3, 3), windows_per_pod=120):
    rng = np.random.default_rng(seed)
    rows = []
    run = 0
    for split, n_runs in zip(("train", "val", "test"), runs_per_split, strict=True):
        for _ in range(n_runs):
            run += 1
            for pod in ("backend-a", "backend-b"):
                attacks = {}
                if pod == "backend-a":
                    for i, label in enumerate(SIGNATURES):
                        start = 10 + i * 25
                        attacks.update({start + j: label for j in range(3)})
                for k in range(windows_per_pod):
                    rows.append(window_row(rng, f"run{run}", pod, k, split, attacks.get(k, BENIGN),
                                           hard=(k % 17 == 0)))
    return pd.DataFrame(rows)


@pytest.fixture(scope="module")
def trained():
    windows = synthetic_windows()
    booster, classes, info = fit(windows)
    policy = calibrate(windows, predict_proba(booster, windows), classes, stride_s=5, window_s=10)
    return windows, booster, policy, info


def test_rules_fire_only_on_their_feature():
    base = pd.DataFrame([dict.fromkeys(FEATURE_COLUMNS, 0)] * 2)
    assert not apply_rules(base)["rule_hits"].map(bool).any()
    trigger = {"cloud_metadata_access": {"n_dst_metadata": 1}, "kernel_module_or_bpf": {"n_kernel_ops": 1},
               "namespace_manipulation": {"n_ns_ops": 1}, "persistence_write": {"n_persistence_write": 1},
               "exec_from_temp": {"n_exec_from_temp": 1}, "ptrace": {"n_ptrace": 1}, "fileless_exec": {"n_memfd": 1},
               "shell_from_app_runtime": {"n_shell_from_app": 1, "rt_python": 1},
               "secret_read_by_app_shell": {"n_secret_access": 1, "n_secret_access_by_shell": 1},
               "setuid_exec_in_app": {"n_setuid_exec": 1}}
    assert set(trigger) == {r.name for r in RULES}
    for name, values in trigger.items():
        row = pd.DataFrame([{**dict.fromkeys(FEATURE_COLUMNS, 0), **values}])
        result = apply_rules(row).iloc[0]
        assert result["rule_hits"] == [name], name
        assert result["rule_isolate"] == (next(r for r in RULES if r.name == name).action == "isolate")


def test_exec_probe_suppresses_shell_rule():
    row = {**dict.fromkeys(FEATURE_COLUMNS, 0), "n_shell_from_app": 1, "rt_python": 1, "n_exec_probe": 1}
    assert apply_rules(pd.DataFrame([row]))["rule_hits"].iloc[0] == []


def test_startup_suppresses_shell_rules():
    row = {**dict.fromkeys(FEATURE_COLUMNS, 0), "n_shell_from_app": 1, "rt_nginx": 1, "in_startup": 1,
           "n_secret_access": 1, "n_secret_access_by_shell": 1}
    assert apply_rules(pd.DataFrame([row]))["rule_hits"].iloc[0] == []


def test_rule_label_is_most_severe():
    row = {**dict.fromkeys(FEATURE_COLUMNS, 0), "n_exec_from_temp": 1, "n_ns_ops": 1}
    assert apply_rules(pd.DataFrame([row]))["rule_label"].iloc[0] == "privesc_escape"


def test_previous_score_needs_same_pod_and_adjacent_window():
    frame = pd.DataFrame({
        "run_id": ["r"] * 4, "namespace": ["n"] * 4, "pod": ["a", "a", "a", "b"],
        "window_start": [T0 + pd.Timedelta(seconds=s) for s in (5, 0, 15, 10)],
    })
    prev = previous_score(frame, np.array([0.2, 0.9, 0.7, 0.5]), stride_s=5)
    assert prev.tolist() == [0.9, 0.0, 0.0, 0.0]  # gap 5->15 is not adjacent; pod b has no predecessor


def test_fit_requires_attacks():
    windows = synthetic_windows(runs_per_split=(2, 1, 1), windows_per_pod=20)
    windows["y_primary"] = BENIGN
    windows["is_attack"] = 0
    with pytest.raises(ValueError, match="no attack windows"):
        fit(windows)


def test_calibration_is_above_benign_validation(trained):
    windows, booster, policy, _ = trained
    p_attack = 1 - predict_proba(booster, windows)[:, policy.classes.index(BENIGN)]
    benign_val = ((windows["split"] == "val") & (windows["y_primary"] == BENIGN)).to_numpy()
    assert policy.classes[0] == BENIGN and set(SIGNATURES) <= set(policy.classes)
    assert 0.5 <= policy.tau_alert <= policy.tau_isolate <= 0.999
    assert (p_attack[benign_val] >= policy.tau_alert).mean() <= 0.001 or policy.tau_alert == 0.999
    assert "warning" in policy.calibration  # fewer than 1000 benign val windows


def test_decisions_are_explained_and_classed(trained):
    windows, booster, policy, _ = trained
    decisions = decide(windows, booster, policy)
    alerts = decisions[decisions["alert"]]
    assert len(alerts) and (alerts["explanation"] != "").all()
    assert (decisions.loc[~decisions["alert"], "pred_class"] == BENIGN).all()
    assert alerts["explanation"].str.startswith(("rules:", "model:")).all()
    assert decisions["isolate"].le(decisions["alert"] | decisions["rule_isolate"]).all()


def test_evaluation_on_separable_data(trained):
    windows, booster, policy, _ = trained
    metrics, _ = evaluate(windows, booster, policy, cluster_pods=50)
    test = metrics["splits"]["test"]
    assert test["incidents"]["incidents"] == 3 * len(SIGNATURES)
    assert test["incidents"]["detection_rate"] >= 0.9
    assert test["benign_alert_rate"] < 0.01
    assert metrics["acceptance"]["explained_decisions"]["status"] == "PASS"
    assert metrics["acceptance"]["heldout_incident_detection"]["status"] == "N/A"
    assert test["macro_f1"] > 0.8
    # 12 incidents and ~700 benign windows cannot show 95% / 0.1% at 95% confidence
    assert metrics["acceptance"]["benign_alert_rate"]["status"] in ("UNRESOLVED", "FAIL")
    assert metrics["acceptance"]["known_incident_detection"]["status"] in ("UNRESOLVED", "FAIL")


def test_incident_ids_split_on_gap_and_pod():
    frame = pd.DataFrame({
        "run_id": ["r"] * 5, "namespace": ["n"] * 5, "pod": ["a", "a", "a", "b", "a"],
        "window_start": [T0 + pd.Timedelta(seconds=s) for s in (0, 5, 30, 5, 10)],
    })
    ids = incident_ids(frame, np.ones(5, dtype=bool), window_s=10)
    assert ids[0] == ids[1] == ids[4] and ids[2] != ids[0] and ids[3] not in (ids[0], ids[2])


def test_confidence_bounds():
    from evaluate import check, lower_proportion, upper_poisson, upper_proportion

    assert upper_proportion(0, 3000) == pytest.approx(0.000998, abs=2e-6)  # "rule of three"
    assert lower_proportion(9, 9) == pytest.approx(0.717, abs=1e-3)
    assert upper_poisson(0) == pytest.approx(2.996, abs=1e-3)
    assert check("benign_alert_rate", 0.0, 0.004) == "UNRESOLVED"
    assert check("benign_alert_rate", 0.0, 0.0009) == "PASS"
    assert check("known_incident_detection", 0.9, 0.7) == "FAIL"
    assert check("macro_f1", float("nan")) == "N/A"


def test_envelope_flags_unseen_behaviour_and_explains():
    windows = synthetic_windows(runs_per_split=(3, 1, 1), windows_per_pod=60)
    windows["workload"] = "backend"
    benign_train = windows[(windows["split"] == "train") & (windows["y_primary"] == BENIGN)]
    envelope = Envelope.fit(windows)
    assert "backend" in envelope.limits
    assert envelope.score(benign_train).max() == 0  # training benign is inside its own envelope
    row = benign_train.iloc[[0]].copy()
    row["n_novel_dest"] = 3
    row["n_dst_world"] = 4
    assert envelope.score(row)[0] >= 4
    text = envelope.explain(row)[0]
    assert text.startswith("anomaly: ") and "n_dst_world=4 > benign max 0" in text
    loud = benign_train.iloc[[0]].copy()
    loud["n_events"] = 10_000  # load-driven volume is not part of the envelope
    assert envelope.score(loud)[0] == 0


def test_anomaly_alerts_but_never_isolates(trained):
    windows, booster, policy, _ = trained
    envelope = Envelope.fit(windows)
    row = windows[(windows["split"] == "test") & (windows["y_primary"] == BENIGN)].iloc[[0]].copy()
    row["n_novel_dest"] = 5
    row["n_distinct_dst_ports"] = 9
    decision = decide(row, booster, policy, envelope).iloc[0]
    assert decision["anomaly"] and decision["alert"]
    assert decision["isolate"] == (decision["rule_isolate"] or decision["model_isolate"])
    # a window that only the envelope flags is an alert with class "anomaly", never an isolation
    decisions = decide(windows, booster, policy, envelope)
    only = decisions[decisions["pred_class"] == "anomaly"]
    assert not (only["isolate"] & ~only["model_isolate"] & ~only["rule_isolate"]).any()


def test_f1_table():
    macro, table = f1_table(pd.Series(["benign", "benign", "rce_shell", "rce_shell"]),
                            pd.Series(["benign", "rce_shell", "rce_shell", "rce_shell"]))
    assert table["rce_shell"]["precision"] == pytest.approx(2 / 3, abs=1e-4)
    assert table["benign"]["recall"] == 0.5
    assert macro == pytest.approx((2 / 3 + 0.8) / 2, abs=1e-3)


def test_cli_train_and_evaluate(tmp_path):
    windows = synthetic_windows(seed=1)
    # as build_dataset.py --heldout-techniques does: the technique leaves every split
    windows.loc[windows["y_primary"] == "exfiltration", "split"] = "heldout"
    data = tmp_path / "features"
    data.mkdir()
    windows.to_parquet(data / "windows.parquet", index=False)
    (data / "features.json").write_text(json.dumps({"window_s": 10, "stride_s": 5}))
    artifacts = tmp_path / "artifacts"
    run = lambda *args: subprocess.run([sys.executable, *args], cwd=HERE, capture_output=True, text=True)  # noqa: E731
    result = run("train.py", "--windows", str(data / "windows.parquet"), "--out", str(artifacts))
    assert result.returncode == 0, result.stderr
    assert {"model.txt", "policy.json", "train_info.json", "feature_importance.csv"} <= \
        {p.name for p in artifacts.iterdir()}
    assert Policy.load(artifacts / "policy.json").stride_s == 5

    result = run("evaluate.py", "--windows", str(data / "windows.parquet"), "--artifacts", str(artifacts))
    assert result.returncode == 0, result.stderr
    report = (artifacts / "report" / "report.md").read_text()
    assert "Acceptance criteria" in report and "heldout_incident_detection" in report
    metrics = json.loads((artifacts / "report" / "metrics.json").read_text())
    heldout = metrics["splits"]["heldout"]["incidents"]
    assert heldout["incidents"] == 14
    assert heldout["detection_rate"] >= 0.8  # caught by the benign envelope, not the classifier
    assert (artifacts / "envelope.json").exists()
    assert "exfiltration" not in Policy.load(artifacts / "policy.json").classes
    assert len(pd.read_parquet(artifacts / "report" / "decisions.parquet")) == len(windows)


def test_cli_benign_only(tmp_path):
    windows = synthetic_windows(seed=2, runs_per_split=(4, 2, 2), windows_per_pod=60)
    windows = windows[windows["is_attack"] == 0].copy()
    windows["workload"] = "backend"
    data = tmp_path / "features"
    data.mkdir()
    windows.to_parquet(data / "windows.parquet", index=False)
    (data / "features.json").write_text(json.dumps({"window_s": 10, "stride_s": 5}))
    artifacts = tmp_path / "artifacts"
    run = lambda *args: subprocess.run([sys.executable, *args], cwd=HERE, capture_output=True, text=True)  # noqa: E731
    result = run("train.py", "--benign-only", "--windows", str(data / "windows.parquet"), "--out", str(artifacts))
    assert result.returncode == 0, result.stderr
    assert not (artifacts / "model.txt").exists()
    policy = Policy.load(artifacts / "policy.json")
    assert policy.classes == [BENIGN] and policy.tau_anomaly >= 1.0
    result = run("evaluate.py", "--windows", str(data / "windows.parquet"), "--artifacts", str(artifacts))
    assert result.returncode == 0, result.stderr
    metrics = json.loads((artifacts / "report" / "metrics.json").read_text())
    assert metrics["splits"]["test"]["benign_alert_rate"] == 0
    assert metrics["latency"]["trees"] == 0
    assert metrics["acceptance"]["macro_f1"]["status"] == "N/A"  # no attack windows: nothing to score
