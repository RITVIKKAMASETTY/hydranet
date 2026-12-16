import json
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import OpsConfig, sample_config  # noqa: E402
from ops import ADMIN_COMMANDS, OpsGenerator  # noqa: E402
from runlog import Activity, RunLog  # noqa: E402


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> bool:
        self.now += max(0.0, seconds)
        return False


class FakeExecutor:
    namespace = "hydranet-lab"

    def __init__(self, fail: set[str] | None = None, unsupported: set[str] | None = None):
        self.calls: list[tuple] = []
        self.rng = random.Random(0)
        self.call_times: list[float] = []
        self.clock = None
        self.fail = fail or set()
        self.unsupported = unsupported or set()

    def supports(self, activity: str) -> bool:
        return activity not in self.unsupported

    def pods(self, workload):
        return [f"{workload}-0", f"{workload}-1"]  # two replicas, like the frontend

    def _mark(self):
        if self.clock is not None:
            self.call_times.append(self.clock.now)

    def exec(self, workload, command, pod=None):
        self._mark()
        pod = pod or self.rng.choice(self.pods(workload))  # like KubectlExecutor: a random replica
        self.calls.append(("exec", workload, command, pod))
        if "exec" in self.fail:
            raise RuntimeError("exec failed")
        return pod, 0, ""

    def restart(self, workload):
        self._mark()
        self.calls.append(("restart", workload))
        if "restart" in self.fail:
            raise RuntimeError("restart failed")

    def delete_pod(self, workload):
        self._mark()
        self.calls.append(("delete_pod", workload))
        return f"{workload}-0"

    def backup(self):
        self._mark()
        self.calls.append(("backup",))
        return "manual-backup-1"

    def scale(self, workload, replicas):
        self._mark()
        self.calls.append(("scale", workload, replicas))


def ops_config(**overrides) -> OpsConfig:
    values = dict(
        admin_exec_session=300, rollout_restart=900, delete_pod=1200, manual_backup=900,
        scale_frontend=900, db_maintenance=900, migration_check=1200, warmup_seconds=600,
    )
    values.update(overrides)
    return OpsConfig(**values)


def make_generator(tmp_path, executor, config=None, seed=7):
    clock = FakeClock()
    executor.clock = clock
    runlog = RunLog(tmp_path / "runlog.jsonl")
    generator = OpsGenerator(
        executor, runlog, "run-1", config or ops_config(), seed,
        clock=clock.clock, sleep=clock.sleep,
    )
    return generator, runlog, clock


def test_sample_config_is_deterministic_and_in_range():
    a = sample_config(42, 3600)
    b = sample_config(42, 3600)
    c = sample_config(43, 3600)

    assert a == b
    assert a != c
    assert 8 <= a.traffic.peak_users <= 60
    assert 1 <= a.traffic.min_users <= a.traffic.peak_users
    assert a.traffic.wait_min < a.traffic.wait_max
    assert a.ops.warmup_seconds == 600
    assert json.loads(a.to_json())["seed"] == 42


def test_configs_vary_across_seeds():
    peaks = {sample_config(seed, 3600).traffic.peak_users for seed in range(50)}
    assert len(peaks) > 15


def test_runlog_rejects_unknown_label(tmp_path):
    runlog = RunLog(tmp_path / "log.jsonl")
    with pytest.raises(ValueError):
        runlog.write(Activity(run_id="r", actor="operator", activity="x", namespace="n", label="evil"))
    with pytest.raises(ValueError):
        runlog.write(Activity(run_id="r", actor="intruder", activity="x", namespace="n"))


def test_generator_respects_warmup_and_logs_every_activity(tmp_path):
    executor = FakeExecutor()
    generator, runlog, clock = make_generator(tmp_path, executor)

    generator.run(duration_seconds=4 * 3600)
    entries = runlog.read()

    assert len(entries) > 10
    assert {e["activity"] for e in entries} >= {"admin_exec_session", "rollout_restart"}
    for entry in entries:
        assert entry["run_id"] == "run-1"
        assert entry["actor"] == "operator"
        assert entry["label"] == "benign"
        assert entry["status"] == "ok"
        assert entry["ts_end"] >= entry["ts_start"]

    assert executor.call_times and min(executor.call_times) >= 600
    assert max(executor.call_times) < 4 * 3600 + 600  # last activity may overrun slightly


def test_generator_never_starts_before_warmup(tmp_path):
    executor = FakeExecutor()
    generator, runlog, clock = make_generator(tmp_path, executor)

    generator.run(duration_seconds=500)  # shorter than warm-up

    assert executor.calls == []
    assert runlog.read() == []


def test_admin_session_uses_known_commands(tmp_path):
    executor = FakeExecutor()
    generator, runlog, _ = make_generator(tmp_path, executor)

    for _ in range(20):
        generator.perform("admin_exec_session")

    for entry in runlog.read():
        assert entry["hard_negative"] is True
        assert 2 <= len(entry["commands"]) <= 6
        assert set(entry["commands"]) <= set(ADMIN_COMMANDS[entry["workload"]])


def test_failures_are_recorded_not_raised(tmp_path):
    executor = FakeExecutor(fail={"restart"})
    generator, runlog, _ = make_generator(tmp_path, executor)

    record = generator.perform("rollout_restart")

    assert record.status == "failed"
    assert "restart failed" in record.detail
    assert runlog.read()[0]["status"] == "failed"


def test_unsupported_and_disabled_activities_are_skipped(tmp_path):
    executor = FakeExecutor(unsupported={"scale_frontend"})
    config = ops_config(delete_pod=0)
    generator, runlog, _ = make_generator(tmp_path, executor, config=config)

    generator.run(duration_seconds=6 * 3600)
    activities = {e["activity"] for e in runlog.read()}

    assert "scale_frontend" not in activities
    assert "delete_pod" not in activities


def test_scale_frontend_alternates(tmp_path):
    executor = FakeExecutor()
    generator, _, _ = make_generator(tmp_path, executor)

    generator.perform("scale_frontend")
    generator.perform("scale_frontend")

    assert [c[2] for c in executor.calls if c[0] == "scale"] == [3, 2]


def test_admin_session_runs_every_command_in_the_logged_pod(tmp_path):
    for seed in range(20):
        executor = FakeExecutor()
        log = RunLog(tmp_path / f"runlog-{seed}.jsonl")
        generator = OpsGenerator(executor, log, "run-1", ops_config(), seed=seed, sleep=lambda s: None)
        generator.perform("admin_exec_session")
        entry = log.read()[-1]
        pods = {call[3] for call in executor.calls if call[0] == "exec"}
        assert pods == {entry["pod"]}, (seed, pods, entry["pod"])
        assert len(entry["commands"]) >= 2


def test_admin_sessions_cover_every_workload_first(tmp_path):
    from ops import ADMIN_TARGET_WEIGHTS

    executor = FakeExecutor()
    log = RunLog(tmp_path / "runlog.jsonl")
    generator = OpsGenerator(executor, log, "run-1", ops_config(), seed=3, sleep=lambda s: None)
    for _ in range(len(ADMIN_TARGET_WEIGHTS)):
        generator.perform("admin_exec_session")
    assert {e["workload"] for e in log.read()} == set(ADMIN_TARGET_WEIGHTS)
