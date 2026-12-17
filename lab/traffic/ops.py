"""Operations generator: the routine work operators and the platform do.

Every action is recorded in the run log with its time window and target so
the labeller can mark the resulting telemetry as benign. Most of these are
hard negatives: legitimate activity that looks suspicious out of context
(shells outside the entrypoint tree, reading .env, bulk database reads,
restarts that re-run startup code).
"""

from __future__ import annotations

import logging
import random
import shlex
import subprocess
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol

from config import OpsConfig
from runlog import Activity, RunLog, utc_now

log = logging.getLogger("ops")

# Read-only commands an operator might run while inspecting each container.
# Every command exists in the corresponding image.
ADMIN_COMMANDS: dict[str, list[str]] = {
    "backend": [
        "ls -la /app",
        "cat /app/.env",
        "env | sort",
        "df -h",
        "du -sh /data/uploads",
        "ls -la /data/uploads | head -n 20",
        "python --version",
        "pip list 2>/dev/null | head -n 20",
        "head -n 20 /app/app/main.py",
        "alembic current",
        "id",
        "hostname",
        "cat /etc/os-release",
        "date -u",
    ],
    "worker": [
        "ls -la /tmp",
        "stat /tmp/worker-heartbeat",
        "python -m app.healthcheck; echo exit=$?",
        "cat /app/.env",
        "env | sort",
        "df -h",
        "id",
        "date -u",
    ],
    "postgres": [
        "psql -U shop -d shop -c 'select count(*) from orders'",
        "psql -U shop -d shop -c '\\dt'",
        "psql -U shop -d shop -c 'select pg_size_pretty(pg_database_size(current_database()))'",
        "psql -U shop -d shop -c 'select pid, state, query_start from pg_stat_activity'",
        'du -sh "$PGDATA"',
        'ls "$PGDATA"',
        "ps aux",
        "df -h",
        "id",
    ],
    "frontend": [
        "nginx -t",
        "cat /etc/nginx/conf.d/default.conf",
        "ls -la /usr/share/nginx/html",
        "ls -la /usr/share/nginx/html/assets",
        "wget -qO- http://127.0.0.1:8080/nginx-health",
        "ps",
        "df -h",
        "id",
    ],
}

ADMIN_TARGET_WEIGHTS = {"backend": 5, "worker": 2, "postgres": 3, "frontend": 2}
RESTARTABLE = {"backend": 5, "worker": 3, "frontend": 2}
DELETABLE = {"backend": 4, "worker": 3, "frontend": 3, "postgres": 1}
CONTAINERS = {"backend": "backend", "worker": "worker", "postgres": "postgres", "frontend": "frontend"}


class Executor(Protocol):
    """Performs operations against the deployment (cluster or compose)."""

    namespace: str

    def pods(self, workload: str) -> list[str]: ...
    def exec(self, workload: str, command: str, pod: str | None = None) -> tuple[str, int, str]: ...
    def restart(self, workload: str) -> None: ...
    def delete_pod(self, workload: str) -> str: ...
    def backup(self) -> str: ...
    def scale(self, workload: str, replicas: int) -> None: ...
    def supports(self, activity: str) -> bool: ...


def _run(args: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    log.debug("run: %s", shlex.join(args))
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def _checked(args: list[str], timeout: int = 120) -> str:
    result = _run(args, timeout)
    if result.returncode != 0:
        raise RuntimeError(f"{shlex.join(args)} failed: {result.stderr.strip()[:300]}")
    return result.stdout


class KubectlExecutor:
    def __init__(self, namespace: str = "hydranet-lab", kubectl: str = "kubectl") -> None:
        self.namespace = namespace
        self.kubectl = kubectl

    def _k(self, *args: str) -> list[str]:
        return [self.kubectl, "-n", self.namespace, *args]

    def _kind(self, workload: str) -> str:
        return "statefulset" if workload == "postgres" else "deployment"

    def supports(self, activity: str) -> bool:
        return True

    def pods(self, workload: str) -> list[str]:
        output = _checked(
            self._k(
                "get", "pods", "-l", f"app.kubernetes.io/name={workload}",
                "--field-selector=status.phase=Running",
                "-o", "jsonpath={.items[*].metadata.name}",
            )
        )
        return output.split()

    def exec(self, workload: str, command: str, pod: str | None = None) -> tuple[str, int, str]:
        """Run `sh -c command` in `pod`, or in a random running Pod of the workload."""
        if pod is None:
            pods = self.pods(workload)
            if not pods:
                raise RuntimeError(f"no running pods for {workload}")
            pod = random.choice(pods)
        result = _run(
            self._k("exec", pod, "-c", CONTAINERS[workload], "--", "sh", "-c", command),
            timeout=60,
        )
        return pod, result.returncode, (result.stdout + result.stderr)[-500:]

    def restart(self, workload: str) -> None:
        target = f"{self._kind(workload)}/{workload}"
        _checked(self._k("rollout", "restart", target))
        _checked(self._k("rollout", "status", target, "--timeout=300s"), timeout=330)

    def delete_pod(self, workload: str) -> str:
        pods = self.pods(workload)
        if not pods:
            raise RuntimeError(f"no running pods for {workload}")
        pod = random.choice(pods)
        _checked(self._k("delete", "pod", pod, "--wait=true", "--timeout=120s"), timeout=150)
        _checked(
            self._k("rollout", "status", f"{self._kind(workload)}/{workload}", "--timeout=300s"),
            timeout=330,
        )
        return pod

    def backup(self) -> str:
        job = f"manual-backup-{datetime.now(timezone.utc):%Y%m%d%H%M%S}"
        _checked(self._k("create", "job", job, "--from=cronjob/postgres-backup"))
        _checked(
            self._k("wait", "--for=condition=complete", f"job/{job}", "--timeout=300s"),
            timeout=330,
        )
        return job

    def scale(self, workload: str, replicas: int) -> None:
        target = f"{self._kind(workload)}/{workload}"
        _checked(self._k("scale", target, f"--replicas={replicas}"))
        _checked(self._k("rollout", "status", target, "--timeout=300s"), timeout=330)

    def scheduled_jobs(self) -> list[dict]:
        """Jobs created by the backup CronJob, for the run log."""
        import json

        output = _checked(self._k("get", "jobs", "-o", "json"))
        jobs = []
        for item in json.loads(output)["items"]:
            owners = item["metadata"].get("ownerReferences", [])
            if not any(o.get("kind") == "CronJob" for o in owners):
                continue
            status = item.get("status", {})
            jobs.append(
                {
                    "name": item["metadata"]["name"],
                    "start": status.get("startTime"),
                    "end": status.get("completionTime"),
                    "succeeded": bool(status.get("succeeded")),
                }
            )
        return jobs


class ComposeExecutor:
    """Local smoke-test executor using `docker compose` (no Kubernetes)."""

    def __init__(self, compose_file: str, namespace: str = "compose") -> None:
        self.namespace = namespace
        self.compose_file = compose_file

    def _c(self, *args: str) -> list[str]:
        return ["docker", "compose", "-f", self.compose_file, *args]

    def supports(self, activity: str) -> bool:
        # The frontend publishes a fixed host port, so it cannot be scaled.
        return activity != "scale_frontend"

    def pods(self, workload: str) -> list[str]:
        output = _checked(self._c("ps", "-q", workload))
        return [f"{workload}:{cid[:12]}" for cid in output.split()]

    def exec(self, workload: str, command: str, pod: str | None = None) -> tuple[str, int, str]:
        pods = self.pods(workload)  # compose runs one container per service; pod is informational
        if not pods:
            raise RuntimeError(f"{workload} is not running")
        result = _run(self._c("exec", "-T", workload, "sh", "-c", command), timeout=60)
        return pods[0], result.returncode, (result.stdout + result.stderr)[-500:]

    def restart(self, workload: str) -> None:
        _checked(self._c("restart", workload), timeout=180)

    def delete_pod(self, workload: str) -> str:
        pods = self.pods(workload)
        _checked(self._c("restart", workload), timeout=180)
        return pods[0] if pods else workload

    def backup(self) -> str:
        _checked(
            self._c("exec", "-T", "postgres", "sh", "-c",
                    "pg_dump -U shop -d shop --format=custom -f /tmp/manual-backup.dump"),
            timeout=300,
        )
        return "postgres"

    def scale(self, workload: str, replicas: int) -> None:
        raise NotImplementedError("scaling is not supported with compose")


@dataclass
class _Schedule:
    activity: str
    interval: int
    next_at: float


class OpsGenerator:
    def __init__(
        self,
        executor: Executor,
        runlog: RunLog,
        run_id: str,
        config: OpsConfig,
        seed: int,
        clock=time.monotonic,
        sleep=None,
    ) -> None:
        self.executor = executor
        self.runlog = runlog
        self.run_id = run_id
        self.config = config
        self.rng = random.Random(seed + 2)
        self.clock = clock
        self.stop_event = threading.Event()
        self.sleep = sleep or self.stop_event.wait
        self.frontend_replicas = 2
        # Admin sessions visit every workload once (in random order) before
        # falling back to the weighted choice, so even short runs cover each
        # workload's operator activity: the envelope must have seen it in training.
        self.admin_unvisited = list(ADMIN_TARGET_WEIGHTS)
        self.rng.shuffle(self.admin_unvisited)
        self.handlers = {
            "admin_exec_session": self.admin_exec_session,
            "rollout_restart": self.rollout_restart,
            "delete_pod": self.delete_pod,
            "manual_backup": self.manual_backup,
            "scale_frontend": self.scale_frontend,
            "db_maintenance": self.db_maintenance,
            "migration_check": self.migration_check,
        }

    # ---- scheduling -----------------------------------------------------

    def _schedules(self, start: float) -> list[_Schedule]:
        schedules = []
        for activity in self.handlers:
            interval = getattr(self.config, activity)
            if interval <= 0 or not self.executor.supports(activity):
                continue
            first = start + self.config.warmup_seconds + self.rng.expovariate(1 / interval)
            schedules.append(_Schedule(activity, interval, first))
        return schedules

    def run(self, duration_seconds: int) -> None:
        start = self.clock()
        end = start + duration_seconds
        schedules = self._schedules(start)
        log.info(
            "operations: %s",
            ", ".join(f"{s.activity}~{s.interval}s" for s in schedules) or "none",
        )

        while not self.stop_event.is_set() and schedules:
            upcoming = min(schedules, key=lambda s: s.next_at)
            if upcoming.next_at >= end:
                break
            wait = upcoming.next_at - self.clock()
            if wait > 0 and self.sleep(wait):
                break  # stop requested

            self.perform(upcoming.activity)
            upcoming.next_at = max(self.clock(), upcoming.next_at) + self.rng.expovariate(
                1 / upcoming.interval
            )

    def stop(self) -> None:
        self.stop_event.set()

    def perform(self, activity: str) -> Activity:
        record = Activity(
            run_id=self.run_id,
            actor="operator",
            activity=activity,
            namespace=self.executor.namespace,
        )
        try:
            self.handlers[activity](record)
        except Exception as exc:  # record failures, keep generating
            record.status = "failed"
            record.detail = str(exc)[:500]
            log.warning("%s failed: %s", activity, exc)
        record.ts_end = utc_now()
        self.runlog.write(record)
        log.info("%s %s %s", activity, record.status, record.pod or record.workload or "")
        return record

    def _pick(self, weights: dict[str, int]) -> str:
        names = list(weights)
        return self.rng.choices(names, weights=[weights[n] for n in names])[0]

    # ---- activities -----------------------------------------------------

    def admin_exec_session(self, record: Activity) -> None:
        """An operator inspecting a container with a few commands."""
        workload = self.admin_unvisited.pop() if self.admin_unvisited else self._pick(ADMIN_TARGET_WEIGHTS)
        pool = ADMIN_COMMANDS[workload]
        commands = self.rng.sample(pool, k=self.rng.randint(2, min(6, len(pool))))

        record.workload = workload
        record.container = CONTAINERS[workload]
        record.hard_negative = True
        record.detail = "interactive exec session"

        # One session, one Pod: with several replicas, every command must land
        # where the run log says, or the labeller looks in the wrong Pod.
        pods = self.executor.pods(workload)
        if not pods:
            raise RuntimeError(f"no running pods for {workload}")
        record.pod = self.rng.choice(pods)
        for command in commands:
            _, returncode, _ = self.executor.exec(workload, command, pod=record.pod)
            record.commands.append(command)
            if returncode != 0:
                record.detail += f"; '{command}' exited {returncode}"
            self.sleep(self.rng.uniform(1.0, 8.0))

    def rollout_restart(self, record: Activity) -> None:
        """Restart re-runs startup: .env read, migrations, new connections."""
        workload = self._pick(RESTARTABLE)
        record.workload = workload
        record.hard_negative = True
        self.executor.restart(workload)
        self.sleep(30)  # include post-start settling in the window

    def delete_pod(self, record: Activity) -> None:
        workload = self._pick(DELETABLE)
        record.workload = workload
        record.hard_negative = True
        record.pod = self.executor.delete_pod(workload)
        self.sleep(30)

    def manual_backup(self, record: Activity) -> None:
        """On-demand pg_dump: a legitimate bulk read of the whole database."""
        record.workload = "postgres-backup"
        record.hard_negative = True
        record.detail = f"job {self.executor.backup()}"

    def scale_frontend(self, record: Activity) -> None:
        self.frontend_replicas = 3 if self.frontend_replicas == 2 else 2
        record.workload = "frontend"
        record.detail = f"replicas={self.frontend_replicas}"
        self.executor.scale("frontend", self.frontend_replicas)

    def db_maintenance(self, record: Activity) -> None:
        record.workload = "postgres"
        record.container = "postgres"
        record.hard_negative = True
        for command in (
            "psql -U shop -d shop -c 'VACUUM ANALYZE'",
            "psql -U shop -d shop -c 'select relname, n_live_tup from pg_stat_user_tables'",
        ):
            pod, returncode, _ = self.executor.exec("postgres", command)
            record.pod = pod
            record.commands.append(command)
            if returncode != 0:
                raise RuntimeError(f"'{command}' exited {returncode}")

    def migration_check(self, record: Activity) -> None:
        record.workload = "backend"
        record.container = "backend"
        record.hard_negative = True
        for command in ("alembic current", "alembic history"):
            pod, returncode, _ = self.executor.exec("backend", command)
            record.pod = pod
            record.commands.append(command)
            if returncode != 0:
                raise RuntimeError(f"'{command}' exited {returncode}")
