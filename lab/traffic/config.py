"""Per-run configuration, sampled from a seed.

Every collection run draws its own load level, user mix and operations
rates so the model does not memorise one run's rhythm. The same seed always
produces the same configuration.
"""

from __future__ import annotations

import json
import random
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class TrafficConfig:
    peak_users: int
    min_users: int
    cycle_seconds: int  # period of the compressed "day" load curve
    burst_probability: float  # chance per 30 s of a short traffic burst
    spawn_rate: float
    shopper_weight: int
    catalog_weight: int
    browser_weight: int
    wait_min: float
    wait_max: float


@dataclass(frozen=True)
class OpsConfig:
    """Mean interval (seconds) between each operations activity; 0 disables."""

    admin_exec_session: int
    rollout_restart: int
    delete_pod: int
    manual_backup: int
    scale_frontend: int
    db_maintenance: int
    migration_check: int
    warmup_seconds: int  # no operations during warm-up (baseline learning)


@dataclass(frozen=True)
class RunConfig:
    seed: int
    duration_seconds: int
    traffic: TrafficConfig
    ops: OpsConfig

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True)


def sample_config(seed: int, duration_seconds: int) -> RunConfig:
    rng = random.Random(seed)

    peak = rng.randint(8, 60)
    traffic = TrafficConfig(
        peak_users=peak,
        min_users=max(1, int(peak * rng.uniform(0.05, 0.3))),
        cycle_seconds=rng.choice([600, 900, 1200, 1800]),
        burst_probability=round(rng.uniform(0.0, 0.15), 3),
        spawn_rate=round(rng.uniform(1.0, 5.0), 2),
        shopper_weight=rng.randint(4, 10),
        catalog_weight=rng.randint(1, 3),
        browser_weight=rng.randint(2, 8),
        wait_min=round(rng.uniform(0.5, 2.0), 2),
        wait_max=round(rng.uniform(3.0, 8.0), 2),
    )

    def interval(low: int, high: int, disable_chance: float = 0.0) -> int:
        if rng.random() < disable_chance:
            return 0
        return rng.randint(low, high)

    ops = OpsConfig(
        admin_exec_session=interval(300, 1200),
        rollout_restart=interval(900, 2700, disable_chance=0.2),
        delete_pod=interval(1200, 3600, disable_chance=0.3),
        manual_backup=interval(900, 3600, disable_chance=0.3),
        scale_frontend=interval(900, 2400, disable_chance=0.4),
        db_maintenance=interval(900, 2400, disable_chance=0.2),
        migration_check=interval(1200, 3600, disable_chance=0.4),
        warmup_seconds=min(600, duration_seconds // 6),
    )

    return RunConfig(seed=seed, duration_seconds=duration_seconds, traffic=traffic, ops=ops)
