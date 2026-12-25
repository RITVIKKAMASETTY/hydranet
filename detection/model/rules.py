"""Deterministic detection rules over single events.

Rules are the high-precision layer: each one names the behaviour it matches
and the class it implies. A hit raises an alert and adds the rule's weight to
the Pod's severity (model.py). No rule isolates a Pod on its own, because each
behaviour has legitimate uses somewhere: cloud SDKs read the metadata endpoint,
monitoring agents load BPF programs, some images write startup files or run
helpers from /tmp. Those rules are WEAK: even together with one very unusual
event they do not reach the isolation threshold.

Every rule is measured on benign events in the evaluation report. A rule
with benign hits must be narrowed, not ignored.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import numpy as np
import pandas as pd

from common import CLASS_PRIORITY

WEAK, STRONG = 4.0, 8.0  # severity added by a hit, on the scale of seqmodel.py surprises (nats)
STARTUP_S = 60
NAMESPACE_CALLS = ("sys_unshare", "sys_setns", "sys_mount")
KERNEL_CALLS = ("sys_finit_module", "sys_init_module", "sys_bpf")


@dataclass(frozen=True)
class Rule:
    name: str
    label: str
    weight: float
    description: str
    match: Callable[[pd.DataFrame], pd.Series]


def _exec(e: pd.DataFrame) -> pd.Series:
    return e["event_type"] == "process_exec"


def _in_running_app(e: pd.DataFrame) -> pd.Series:
    # Image entrypoints (e.g. nginx-unprivileged's /docker-entrypoint.sh) run
    # shells in the first seconds of a container; the sequence model still sees those events.
    return e["in_init_tree"] & ~e["maybe_exec_probe"] & (e["since_start_s"] >= STARTUP_S)


RULES: list[Rule] = [
    Rule("cloud_metadata_access", "ssrf", WEAK,
         "outbound connection to the cloud metadata endpoint (169.254.169.254)",
         lambda e: (e["event_type"] == "net_connect") & (e["dest_class"] == "metadata")),
    Rule("kernel_module_or_bpf", "privesc_escape", WEAK,
         "kernel module load or bpf() from inside an application container",
         lambda e: e["function"].isin(KERNEL_CALLS)),
    Rule("namespace_manipulation", "privesc_escape", WEAK,
         "unshare/setns/mount from inside an application container",
         lambda e: e["function"].isin(NAMESPACE_CALLS)),
    Rule("persistence_write", "persistence", WEAK,
         "write to cron, shell profiles, systemd units, ld.so.preload or authorized_keys",
         lambda e: (e["path_cat"] == "persistence") & e["is_write"]),
    Rule("exec_from_temp", "rce_shell", WEAK,
         "a binary executed from /tmp, /dev/shm or /var/tmp",
         lambda e: _exec(e) & e["exec_from_temp"]),
    Rule("ptrace", "privesc_escape", STRONG,
         "ptrace() from an application container",
         lambda e: e["function"] == "sys_ptrace"),
    Rule("fileless_exec", "rce_shell", STRONG,
         "memfd_create(), often used to run code without touching disk; PHP itself does it once "
         "at start-up, for the lock of its opcode cache",
         lambda e: (e["function"] == "sys_memfd_create")
         & ~((e["runtime"] == "php") & e["by_runtime"] & (e["since_start_s"] < STARTUP_S))),
    Rule("shell_from_app_runtime", "rce_shell", STRONG,
         "the application process (python/nginx/node/php) started a shell, outside exec probes and start-up",
         lambda e: _exec(e) & e["is_shell"] & ~e["parent_is_shell"] & _in_running_app(e)
         & e["runtime"].isin(["python", "nginx", "node", "php"])),
    Rule("secret_read_by_app_shell", "secret_access", STRONG,
         "a shell (or its child) inside the application's process tree read a secret file "
         "(.env, service-account token, keys); kubectl exec sessions do not count",
         lambda e: (e["path_cat"] == "secret") & (e["is_shell"] | e["parent_is_shell"]) & _in_running_app(e)),
    Rule("setuid_exec_in_app", "privesc_escape", STRONG,
         "a setuid binary executed inside the application's process tree",
         lambda e: _exec(e) & e["setuid_binary"] & ~e["maybe_exec_probe"]),
]

BY_NAME = {r.name: r for r in RULES}
_RANK = {name: i for i, name in enumerate(CLASS_PRIORITY)}


def apply_rules(events: pd.DataFrame) -> list[list[str]]:
    """Names of the rules each event hits, in the order of RULES."""
    hits: list[list[str]] = [[] for _ in range(len(events))]
    for rule in RULES:
        for i in np.flatnonzero(rule.match(events).fillna(False).to_numpy(dtype=bool)):
            hits[i].append(rule.name)
    return hits


def most_severe(names: list[str]) -> str:
    return min((BY_NAME[n].label for n in names), key=lambda c: _RANK.get(c, len(_RANK)))
