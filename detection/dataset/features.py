"""Turn labelled events into per-Pod sliding-window training rows.

Pipeline
--------
1. ``enrich``: per-event derived columns (binary basename, shell flags, file
   path category, process-tree depth, workload runtime, time since container
   start, sequence token).
2. ``Baseline``: what each workload normally does (binaries, parent->child
   pairs, file paths, network destinations), learned only from benign events
   of training runs. Training runs are scored leave-one-run-out, so a run's
   own behaviour never counts as "already seen" for itself.
3. ``windowize``: every event joins the windows that cover it (window W,
   stride S, so W/S windows per event), then features and labels are
   aggregated per (run, namespace, Pod, window start).

Windows contain at least one event; idle periods produce no rows.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import numpy as np
import pandas as pd

BENIGN = "benign"

# Attack classes, most severe first: ties in the primary window label go to
# the earlier class.
CLASS_PRIORITY = [
    "privesc_escape",
    "reverse_shell_c2",
    "exfiltration",
    "resource_hijack",
    "persistence",
    "lateral_movement",
    "rce_shell",
    "secret_access",
    "ssrf",
    "file_read_traversal",
    "discovery",
]

SHELLS = {"sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "fish"}
NETWORK_TOOLS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "telnet",
                 "ftp", "nmap", "dig", "nslookup", "host"}
SYSTEM_DIRS = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/")
TEMP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")
NAMESPACE_SYSCALLS = {"sys_unshare", "sys_setns", "sys_mount"}
KERNEL_SYSCALLS = {"sys_finit_module", "sys_init_module", "sys_bpf"}

PATH_RULES: list[tuple[str, re.Pattern]] = [
    ("secret", re.compile(r"(\.env$|/run/secrets/|/var/run/secrets/|^/etc/shadow|^/etc/sudoers|/\.ssh/|"
                          r"id_rsa|id_ed25519|\.pgpass$|\.git-credentials$|/environ$|^/etc/kubernetes/)")),
    ("account", re.compile(r"^/etc/passwd$")),
    ("history", re.compile(r"\.bash_history$")),
    ("persistence", re.compile(r"(^/etc/cron|^/var/spool/cron|ld\.so\.preload|^/etc/profile|^/etc/systemd/|"
                               r"\.bashrc$|\.profile$|authorized_keys$)")),
    ("web_or_code", re.compile(r"(^/usr/share/nginx/html/|^/etc/nginx/|\.py$|\.so$|\.js$|\.html$)")),
]

_HEX = re.compile(r"[0-9a-f]{8,}")
_DIGITS = re.compile(r"\d+")

RUNTIMES = [("python", re.compile(r"^python")), ("nginx", re.compile(r"^nginx")),
            ("postgres", re.compile(r"^(postgres|postmaster)")), ("node", re.compile(r"^node")),
            ("php", re.compile(r"^(apache2|httpd|php)"))]


def basename(path: str) -> str:
    return path.rsplit("/", 1)[-1] if path else ""


# PHP's mail() starts exactly this through a shell. Only plain options are allowed, so
# a command that was added to it, or a file it is told to write, still counts as a shell.
MAIL_COMMAND = re.compile(r'^-c (?:-- )?"?/usr/sbin/sendmail(?: -[A-Za-z0-9@._-]+)*"?$')
MAIL_SHELL = "sh-sendmail"


def program(binary: str, args: str) -> str:
    """The binary's basename, or MAIL_SHELL for a shell that only runs sendmail."""
    name = basename(binary)
    return MAIL_SHELL if name in SHELLS and MAIL_COMMAND.fullmatch(args or "") else name


def normalize_path(path: str) -> str:
    return _DIGITS.sub("<n>", _HEX.sub("<hex>", path or ""))


def path_category(path: str) -> str:
    for name, pattern in PATH_RULES:
        if pattern.search(path or ""):
            return name
    return "other" if path else ""


def runtime_of(binary_basename: str) -> str:
    for name, pattern in RUNTIMES:
        if pattern.search(binary_basename):
            return name
    return "other"


# --------------------------------------------------------------------------
# 1. Per-event enrichment
# --------------------------------------------------------------------------

def _tree_depth(events: pd.DataFrame) -> pd.Series:
    """Depth of each process below its container's oldest known ancestor."""
    execs = events.loc[events["event_type"] == "process_exec", ["run_id", "exec_id", "parent_exec_id"]]
    depth: dict[tuple[str, str], int] = {}
    parents = {(r, e): p for r, e, p in execs.itertuples(index=False) if e}

    def resolve(run: str, exec_id: str) -> int:
        chain = []
        key = (run, exec_id)
        while key in parents and key not in depth and len(chain) < 256:
            chain.append(key)
            key = (run, parents[key])
        base = depth.get(key, 0)
        for offset, item in enumerate(reversed(chain), 1):
            depth[item] = base + offset
        return depth.get((run, exec_id), 0)

    return pd.Series(
        [resolve(r, e) if e else 0 for r, e in zip(events["run_id"], events["exec_id"], strict=True)],
        index=events.index,
    )


def enrich(events: pd.DataFrame) -> pd.DataFrame:
    frame = events.copy()
    frame["bin_base"] = [program(b, a) for b, a in zip(frame["binary"], frame["args"], strict=True)]
    frame["parent_base"] = frame["parent_binary"].map(basename)

    frame["is_shell"] = frame["bin_base"].isin(SHELLS)
    frame["parent_is_shell"] = frame["parent_base"].isin(SHELLS)
    frame["is_network_tool"] = frame["bin_base"].isin(NETWORK_TOOLS)
    frame["exec_from_temp"] = frame["binary"].str.startswith(TEMP_DIRS)
    # Path traversal: kernel-resolved file paths lose the "../" sequence, so the
    # only place it survives is the command line. A read reached via traversal
    # is what tells file_read_traversal apart from a plain secret read.
    frame["has_traversal"] = (frame["args"].fillna("").str.contains(r"\.\.[\\/]", regex=True)
                              | frame["file_path"].fillna("").str.contains(r"\.\.[\\/]", regex=True))
    frame["exec_outside_system_dirs"] = ~frame["binary"].str.startswith(SYSTEM_DIRS) & (frame["binary"] != "")

    frame["path_norm"] = frame["file_path"].map(normalize_path)
    frame["path_cat"] = frame["file_path"].map(path_category)
    frame["is_write"] = frame["file_access"].isin(["write", "read_write"])

    frame["depth"] = _tree_depth(frame)

    # Workload runtime: the first recognised entrypoint-tree binary in each Pod
    # (the container's main process), e.g. python, nginx, postgres. Any event
    # counts, not only exec, so Pods that started before recording still get
    # one; the Go detector (core/detection) uses the same rule.
    pod_keys = ["run_id", "pod", "pod_uid"]  # a StatefulSet reuses Pod names
    init_bins = frame.loc[frame["in_init_tree"] & (frame["bin_base"] != ""), [*pod_keys, "ts", "bin_base"]]
    init_bins = init_bins.assign(runtime=init_bins["bin_base"].map(runtime_of)).sort_values("ts")
    recognised = init_bins[init_bins["runtime"] != "other"]
    runtime = recognised.groupby(pod_keys)["runtime"].first()
    frame = frame.join(runtime, on=pod_keys)
    frame["runtime"] = frame["runtime"].fillna("other")

    # Time since the container started; fall back to the Pod's first event.
    first_seen = frame.groupby(pod_keys)["ts"].transform("min")
    # Same unit on both sides: filling a [us] column with [ns] values gives object dtype.
    started = pd.to_datetime(frame["container_start"], utc=True, errors="coerce").dt.as_unit("ns")
    started = started.where(started.notna(), first_seen.dt.as_unit("ns"))
    frame["since_start_s"] = (frame["ts"] - started).dt.total_seconds().clip(lower=0)

    # The Pod's own main program, not something started later.
    frame["by_runtime"] = (frame["runtime"] != "other") & (frame["bin_base"].map(runtime_of) == frame["runtime"])

    frame["token"] = _tokens(frame)
    return frame


def _tokens(frame: pd.DataFrame) -> pd.Series:
    detail = np.select(
        [
            frame["event_type"].isin(["process_exec", "process_exit"]),
            frame["event_type"] == "file_access",
            frame["event_type"].isin(["net_connect", "net_accept"]),
        ],
        [
            frame["bin_base"],
            frame["path_cat"] + "/" + frame["file_access"],
            frame["dest_class"],
        ],
        default=frame["function"],
    )
    origin = np.where(frame["in_init_tree"], "app", np.where(frame["maybe_exec_probe"], "probe", "ext"))
    return frame["event_type"] + ":" + pd.Series(detail, index=frame.index).astype(str) + ":" + origin


# --------------------------------------------------------------------------
# 2. Baseline of normal behaviour
# --------------------------------------------------------------------------

ITEM_KINDS = ("bin", "pair", "path", "dest")


def _items(frame: pd.DataFrame) -> dict[str, pd.Series]:
    """Behaviour item per event and kind ('' where the kind does not apply)."""
    is_exec = frame["event_type"] == "process_exec"
    is_file = frame["event_type"] == "file_access"
    is_net = frame["event_type"].isin(["net_connect", "net_accept"])
    direction = np.where(frame["event_type"] == "net_accept", "in", "out")
    empty = pd.Series("", index=frame.index)
    return {
        "bin": empty.mask(is_exec, frame["binary"]),
        "pair": empty.mask(is_exec, frame["parent_binary"] + ">" + frame["binary"]),
        "path": empty.mask(is_file, frame["path_norm"] + "|" + frame["file_access"]),
        "dest": empty.mask(is_net, pd.Series(direction, index=frame.index) + ":" + frame["dest_class"]
                           + ":" + frame["dst_port"].astype(str)),
    }


@dataclass
class Baseline:
    """Run counts per (workload_key, kind, item) from benign training events."""

    counts: pd.DataFrame  # columns: wkey, kind, item, n_runs
    per_run: pd.DataFrame  # columns: run_id, wkey, kind, item (presence)
    train_runs: frozenset[str]

    @staticmethod
    def workload_key(frame: pd.DataFrame) -> pd.Series:
        name = frame["workload"].where(frame["workload"] != "", frame["pod"])
        return frame["namespace"] + "/" + name

    @classmethod
    def fit(cls, frame: pd.DataFrame, train_runs: set[str]) -> Baseline:
        clean = frame[frame["run_id"].isin(train_runs) & ~frame["is_attack"] & ~frame["in_attack_window"]]
        wkey = cls.workload_key(clean)
        parts = []
        for kind, items in _items(clean).items():
            part = pd.DataFrame({"run_id": clean["run_id"], "wkey": wkey, "kind": kind, "item": items})
            parts.append(part[part["item"] != ""])
        per_run = (pd.concat(parts, ignore_index=True).drop_duplicates()
                   if parts else pd.DataFrame(columns=["run_id", "wkey", "kind", "item"]))
        counts = per_run.groupby(["wkey", "kind", "item"]).size().rename("n_runs").reset_index()
        return cls(counts, per_run, frozenset(train_runs))

    def novelty(self, frame: pd.DataFrame) -> pd.DataFrame:
        """Boolean novel_<kind> columns: item not seen in the baseline.

        Training runs are scored against the other training runs only.
        """
        wkey = self.workload_key(frame)
        result = {}
        for kind, items in _items(frame).items():
            lookup = pd.DataFrame({"run_id": frame["run_id"], "wkey": wkey, "item": items, "row": frame.index})
            lookup = lookup[lookup["item"] != ""]
            counts = self.counts[self.counts["kind"] == kind]
            lookup = lookup.merge(counts[["wkey", "item", "n_runs"]], on=["wkey", "item"], how="left")
            own = self.per_run[self.per_run["kind"] == kind].assign(own=1)
            lookup = lookup.merge(own[["run_id", "wkey", "item", "own"]], on=["run_id", "wkey", "item"], how="left")
            seen_elsewhere = lookup["n_runs"].fillna(0) - lookup["own"].fillna(0)
            novel = pd.Series(False, index=frame.index)
            novel.loc[lookup["row"].to_numpy()] = (seen_elsewhere <= 0).to_numpy()
            result[f"novel_{kind}"] = novel
        return pd.DataFrame(result, index=frame.index)

    def summary(self) -> dict:
        return {
            "train_runs": sorted(self.train_runs),
            "items": self.counts.groupby("kind").size().to_dict(),
            "workloads": int(self.counts["wkey"].nunique()),
        }


# --------------------------------------------------------------------------
# 3. Windows
# --------------------------------------------------------------------------

FEATURE_COLUMNS = [
    "n_events", "n_exec", "n_exit", "n_file", "n_file_write", "n_connect", "n_accept", "n_priv",
    "n_ns_ops", "n_ptrace", "n_memfd", "n_kernel_ops",
    "n_distinct_binaries", "n_exec_outside_init", "n_exec_probe", "n_shell_exec",
    "n_shell_from_app", "n_exec_by_shell", "n_network_tool_exec", "n_exec_from_temp",
    "n_exec_outside_system_dirs", "n_exec_root", "n_setuid_exec", "max_depth", "n_traversal",
    "n_secret_access", "n_secret_access_by_shell", "n_account_access", "n_history_access", "n_persistence_write",
    "n_web_or_code_write", "n_distinct_paths",
    "n_dst_world", "n_dst_cluster", "n_dst_metadata", "n_dst_private", "n_dst_link_local",
    "n_distinct_dst_ips", "n_distinct_dst_ports", "n_connect_outside_init",
    "n_novel_bin", "n_novel_pair", "n_novel_path", "n_novel_dest", "frac_novel",
    "min_since_start_s", "in_startup",
    "rt_python", "rt_nginx", "rt_postgres", "rt_node", "rt_other",
]
KEYS = ["run_id", "namespace", "pod", "window_start"]

# events.parquet: the per-Pod event stream that the sequence model and the rules read.
EVENT_COLUMNS = [
    "run_id", "namespace", "pod", "pod_uid", "workload", "ts", "token", "runtime", "by_runtime", "since_start_s",
    "event_type", "function", "dest_class", "path_cat", "is_write", "is_shell", "parent_is_shell",
    "exec_from_temp", "setuid_binary", "in_init_tree", "maybe_exec_probe",
    "is_attack", "in_attack_window", "hard_negative", "label", "technique_ids",
]


def windowize(frame: pd.DataFrame, window_s: int = 10, stride_s: int = 5,
              min_attack_events: int = 1) -> pd.DataFrame:
    if window_s % stride_s:
        raise ValueError("window must be a multiple of stride")
    copies = window_s // stride_s

    stride_ns = stride_s * 1_000_000_000
    bucket = frame["ts"].to_numpy(dtype="datetime64[ns]").view("int64") // stride_ns
    parts = []
    for k in range(copies):
        part = frame.assign(window_start=pd.to_datetime((bucket - k) * stride_ns, utc=True))
        parts.append(part)
    expanded = pd.concat(parts, ignore_index=True)
    e = expanded
    t = e["event_type"]

    exec_ = t == "process_exec"
    net_out = t == "net_connect"
    flags = pd.DataFrame({
        "n_events": 1,
        "n_exec": exec_,
        "n_exit": t == "process_exit",
        "n_file": t == "file_access",
        "n_file_write": (t == "file_access") & e["is_write"],
        "n_connect": net_out,
        "n_accept": t == "net_accept",
        "n_priv": t == "priv_change",
        "n_ns_ops": e["function"].isin(NAMESPACE_SYSCALLS),
        "n_ptrace": e["function"] == "sys_ptrace",
        "n_memfd": e["function"] == "sys_memfd_create",
        "n_kernel_ops": e["function"].isin(KERNEL_SYSCALLS),
        "n_exec_outside_init": exec_ & ~e["in_init_tree"],
        "n_exec_probe": exec_ & e["maybe_exec_probe"],
        "n_shell_exec": exec_ & e["is_shell"],
        "n_shell_from_app": exec_ & e["is_shell"] & e["in_init_tree"] & ~e["parent_is_shell"],
        "n_exec_by_shell": exec_ & e["parent_is_shell"] & ~e["maybe_exec_probe"],
        "n_network_tool_exec": exec_ & e["is_network_tool"],
        "n_exec_from_temp": exec_ & e["exec_from_temp"],
        "n_traversal": e["has_traversal"],
        "n_exec_outside_system_dirs": exec_ & e["exec_outside_system_dirs"],
        "n_exec_root": exec_ & (e["euid"] == 0),
        "n_setuid_exec": exec_ & e["setuid_binary"],
        "n_secret_access": e["path_cat"] == "secret",
        # A shell, or a shell's child, inside the app's own process tree read a
        # secret: what an intruder who got code execution through the app does.
        # `kubectl exec` sessions are outside the init tree and do not count.
        "n_secret_access_by_shell": (e["path_cat"] == "secret") & e["in_init_tree"]
        & (e["is_shell"] | e["parent_is_shell"]),
        "n_account_access": e["path_cat"] == "account",
        "n_history_access": e["path_cat"] == "history",
        "n_persistence_write": (e["path_cat"] == "persistence") & e["is_write"],
        "n_web_or_code_write": (e["path_cat"] == "web_or_code") & e["is_write"],
        "n_dst_world": net_out & (e["dest_class"] == "world"),
        "n_dst_cluster": net_out & (e["dest_class"] == "cluster"),
        "n_dst_metadata": net_out & (e["dest_class"] == "metadata"),
        "n_dst_private": net_out & (e["dest_class"] == "private"),
        "n_dst_link_local": net_out & (e["dest_class"] == "link_local"),
        "n_connect_outside_init": net_out & ~e["in_init_tree"],
        "n_novel_bin": e["novel_bin"],
        "n_novel_pair": e["novel_pair"],
        "n_novel_path": e["novel_path"],
        "n_novel_dest": e["novel_dest"],
        "n_attack_events": e["is_attack"],
        "n_hard_negative": e["hard_negative"],
        "n_unattributed_attack_window": e["in_attack_window"] & ~e["is_attack"],
    }).astype("int64")
    flags[KEYS] = e[KEYS]
    grouped = flags.groupby(KEYS, sort=True)
    windows = grouped.sum()

    distinct = e.assign(
        exec_bin=e["binary"].where(exec_),
        fpath=e["path_norm"].where(t == "file_access"),
        dip=e["dst_ip"].where(net_out),
        dport=e["dst_port"].where(net_out),
    ).groupby(KEYS, sort=True).agg(
        n_distinct_binaries=("exec_bin", "nunique"),
        n_distinct_paths=("fpath", "nunique"),
        n_distinct_dst_ips=("dip", "nunique"),
        n_distinct_dst_ports=("dport", "nunique"),
        max_depth=("depth", "max"),
        min_since_start_s=("since_start_s", "min"),
        runtime=("runtime", "first"),
        workload=("workload", "first"),
        node=("node", "first"),
    )
    windows = windows.join(distinct)

    novel_total = windows[["n_novel_bin", "n_novel_pair", "n_novel_path", "n_novel_dest"]].sum(axis=1)
    windows["frac_novel"] = (novel_total / windows["n_events"]).round(6)
    windows["in_startup"] = (windows["min_since_start_s"] < 60).astype("int64")
    named = ("python", "nginx", "postgres", "node")
    for runtime in named:
        windows[f"rt_{runtime}"] = (windows["runtime"] == runtime).astype("int64")
    windows["rt_other"] = (~windows["runtime"].isin(named)).astype("int64")

    windows = windows.join(_window_labels(e, min_attack_events))

    windows = windows.reset_index()
    windows["window_end"] = windows["window_start"] + pd.Timedelta(seconds=window_s)
    return windows


def _window_labels(e: pd.DataFrame, min_attack_events: int) -> pd.DataFrame:
    attack = e[e["is_attack"]]
    rows = attack[KEYS + ["labels", "technique_ids"]].explode("labels")
    rows = rows[rows["labels"] != BENIGN]
    counts = rows.groupby(KEYS + ["labels"]).size().rename("n").reset_index()

    rank = {name: i for i, name in enumerate(CLASS_PRIORITY)}
    counts["rank"] = counts["labels"].map(rank).fillna(len(rank))
    counts = counts.sort_values(KEYS + ["n", "rank"], ascending=[True] * len(KEYS) + [False, True])
    primary = counts.groupby(KEYS).first()["labels"].rename("y_primary")
    multi = counts.groupby(KEYS)["labels"].agg(lambda s: sorted(set(s))).rename("y_labels")
    techniques = (attack[KEYS + ["technique_ids"]].explode("technique_ids").dropna()
                  .groupby(KEYS)["technique_ids"].agg(lambda s: sorted(set(s))).rename("techniques"))
    attack_n = e.groupby(KEYS)["is_attack"].sum()

    labels = pd.DataFrame(index=attack_n.index)
    labels = labels.join(primary).join(multi).join(techniques)
    enough = attack_n >= min_attack_events
    labels["is_attack"] = enough.astype("int64")
    labels.loc[~enough, "y_primary"] = BENIGN
    labels["y_primary"] = labels["y_primary"].fillna(BENIGN)
    labels["y_labels"] = [v if isinstance(v, list) and ok else [BENIGN]
                          for v, ok in zip(labels["y_labels"], enough, strict=True)]
    labels["techniques"] = [v if isinstance(v, list) else [] for v in labels["techniques"]]
    return labels


def finalize(windows: pd.DataFrame) -> pd.DataFrame:
    """Derived window flags used for filtering at training time."""
    w = windows
    w["any_hard_negative"] = (w["n_hard_negative"] > 0).astype("int64")
    # Benign windows overlapping unattributed test activity may hold unlogged
    # attack side effects: recommended to exclude from training.
    w["exclude_recommended"] = ((w["is_attack"] == 0) & (w["n_unattributed_attack_window"] > 0)).astype("int64")
    w["window_id"] = (w["run_id"] + ":" + w["pod"] + ":" +
                      w["window_start"].dt.strftime("%Y%m%dT%H%M%S"))
    return w
