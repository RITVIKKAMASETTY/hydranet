"""Deterministic detection rules over window features.

Rules are the high-precision layer: each one names the behaviour it matches,
the class it implies and its action.

- ``isolate``: behaviour a FastAPI / React (nginx) / PostgreSQL workload has no
  reason to show at all. A hit isolates the Pod on its own.
- ``alert``: suspicious but with plausible benign causes. A hit raises an
  alert, and isolation still needs the model's two-window confirmation.

Every rule is measured on benign windows in the evaluation report. A rule
with benign hits must be demoted to ``alert`` or narrowed, not ignored.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import pandas as pd

from common import CLASS_PRIORITY


@dataclass(frozen=True)
class Rule:
    name: str
    label: str
    action: str  # "isolate" | "alert"
    description: str
    match: Callable[[pd.DataFrame], pd.Series]


def _no_probe(w: pd.DataFrame) -> pd.Series:
    return w["n_exec_probe"] == 0


def _after_startup(w: pd.DataFrame) -> pd.Series:
    # Image entrypoints (e.g. nginx-unprivileged's /docker-entrypoint.sh) run
    # shells in the first seconds of a container; the model still sees those windows.
    return w["in_startup"] == 0


RULES: list[Rule] = [
    Rule("cloud_metadata_access", "ssrf", "isolate",
         "outbound connection to the cloud metadata endpoint (169.254.169.254)",
         lambda w: w["n_dst_metadata"] > 0),
    Rule("kernel_module_or_bpf", "privesc_escape", "isolate",
         "kernel module load or bpf() from inside an application container",
         lambda w: w["n_kernel_ops"] > 0),
    Rule("namespace_manipulation", "privesc_escape", "isolate",
         "unshare/setns/mount from inside an application container",
         lambda w: w["n_ns_ops"] > 0),
    Rule("persistence_write", "persistence", "isolate",
         "write to cron, shell profiles, systemd units, ld.so.preload or authorized_keys",
         lambda w: w["n_persistence_write"] > 0),
    Rule("exec_from_temp", "rce_shell", "isolate",
         "a binary executed from /tmp, /dev/shm or /var/tmp",
         lambda w: w["n_exec_from_temp"] > 0),
    Rule("ptrace", "privesc_escape", "alert",
         "ptrace() from an application container",
         lambda w: w["n_ptrace"] > 0),
    Rule("fileless_exec", "rce_shell", "alert",
         "memfd_create(), often used to run code without touching disk",
         lambda w: w["n_memfd"] > 0),
    Rule("shell_from_app_runtime", "rce_shell", "alert",
         "the application process (python/nginx/node) started a shell, outside exec probes and start-up",
         lambda w: (w["n_shell_from_app"] > 0) & _no_probe(w) & _after_startup(w)
         & ((w["rt_python"] + w["rt_nginx"] + w["rt_node"]) > 0)),
    Rule("secret_read_by_app_shell", "secret_access", "alert",
         "a shell (or its child) inside the application's process tree read a secret file "
         "(.env, service-account token, keys); kubectl exec sessions do not count",
         lambda w: (w["n_secret_access_by_shell"] > 0) & _no_probe(w) & _after_startup(w)),
    Rule("setuid_exec_in_app", "privesc_escape", "alert",
         "a setuid binary executed inside the application's process tree",
         lambda w: (w["n_setuid_exec"] > 0) & _no_probe(w)),
]

_RANK = {name: i for i, name in enumerate(CLASS_PRIORITY)}


def apply_rules(windows: pd.DataFrame, rules: list[Rule] | None = None) -> pd.DataFrame:
    """Per window: rule_hits (names), rule_isolate, rule_label (most severe hit)."""
    rules = RULES if rules is None else rules
    hits = pd.DataFrame({r.name: r.match(windows).fillna(False).astype(bool) for r in rules}, index=windows.index)
    by_name = {r.name: r for r in rules}
    names = [[n for n in hits.columns if row[n]] for row in hits.to_dict("records")] if len(hits.columns) else \
        [[] for _ in range(len(windows))]

    def label(hit_names: list[str]) -> str | None:
        if not hit_names:
            return None
        return min((by_name[n].label for n in hit_names), key=lambda c: _RANK.get(c, len(_RANK)))

    isolate_rules = [r.name for r in rules if r.action == "isolate"]
    return pd.DataFrame({
        "rule_hits": names,
        "rule_isolate": hits[isolate_rules].any(axis=1) if isolate_rules else False,
        "rule_label": [label(n) for n in names],
    }, index=windows.index)


def rules_table() -> list[dict]:
    return [{"name": r.name, "label": r.label, "action": r.action, "description": r.description} for r in RULES]
