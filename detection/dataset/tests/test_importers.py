import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

from build_dataset import build  # noqa: E402
from importers import adfa_ld, lidds2021  # noqa: E402

T0 = 1_700_000_000  # seconds
NS = 1_000_000_000


def sc(t: float, pid: int, proc: str, syscall: str, direction: str, params: str = "", uid: int = 0) -> str:
    return f"{int((T0 + t) * NS)} {uid} {pid} {proc} {pid} {syscall} {direction} {params}".rstrip()


def benign_lines(offset: float = 0.0) -> list[str]:
    lines = []
    for i in range(30):
        t = offset + i
        lines += [
            sc(t, 100, "nginx", "openat", ">", "dirfd=-100(AT_FDCWD) name=/var/www/index.html flags=1(O_RDONLY)"),
            sc(t + 0.01, 100, "nginx", "openat", "<",
               "fd=5(<f>/var/www/index.html) dirfd=-100(AT_FDCWD) name=/var/www/index.html flags=1(O_RDONLY)"),
            sc(t + 0.02, 100, "nginx", "read", ">", "fd=5"),  # dropped: not a kept syscall
            sc(t + 0.03, 100, "nginx", "accept4", "<",
               "fd=6(<4t>172.17.0.1:51000->172.17.0.2:80) tuple=172.17.0.1:51000->172.17.0.2:80"),
        ]
    return lines


def make_recording(folder: Path, name: str, lines: list[str], exploit_at: float | None) -> Path:
    meta = {
        "exploit": exploit_at is not None,
        "time": {
            "container_ready": {"absolute": T0},
            "warmup_end": {"absolute": T0 + 1},
            "exploit": [{"absolute": T0 + exploit_at, "name": "x"}] if exploit_at is not None else [],
        },
    }
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{name}.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(f"{name}.sc", "\n".join(lines) + "\n")
        # LID-DS metadata uses Python-style quotes
        archive.writestr(f"{name}.json", json.dumps(meta).replace('"', "'").replace("True", "true"))
        archive.writestr(f"{name}.pcap", b"")
        archive.writestr(f"{name}.res", "")
    return path


def exploit_lines() -> list[str]:
    lines = benign_lines()
    lines += [
        sc(20, 200, "sh", "execve", "<", "res=0 exe=/bin/sh args=-c.id. tid=200 pid=200 ptid=100"),
        sc(20.5, 200, "sh", "openat", "<", "fd=3(<f>/etc/passwd) name=/etc/passwd flags=1(O_RDONLY)"),
        sc(21, 200, "sh", "connect", "<", "res=0 tuple=172.17.0.2:40000->8.8.8.8:4444"),
        sc(21.5, 200, "sh", "setuid", ">", "uid=0"),
        sc(22, 200, "sh", "procexit", ">", "status=0"),
    ]
    return sorted(lines, key=lambda line: int(line.split(" ", 1)[0]))


def lidds_tree(root: Path) -> Path:
    scen = root / "CVE-2020-9484"
    make_recording(scen / "training", "normal_a", benign_lines(), None)
    make_recording(scen / "validation", "normal_b", benign_lines(), None)
    make_recording(scen / "test" / "normal", "normal_c", benign_lines(), None)
    make_recording(scen / "test" / "normal_and_attack", "attack_a", exploit_lines(), exploit_at=19.5)
    return scen


def test_parse_helpers():
    line = lidds2021.parse_line(sc(1, 7, "python3", "openat", "<", "fd=3(<f>/app/.env) name=/app/.env flags=1"))
    assert (line.pid, line.process, line.syscall, line.direction) == (7, "python3", "openat", "<")
    assert lidds2021.extract_path(line.params) == "/app/.env"
    assert lidds2021.extract_path("dirfd=-100 name=/tmp/x(/tmp/x) flags=O_RDONLY") == "/tmp/x"
    assert lidds2021.extract_tuple("tuple=10.0.0.1:5->10.0.0.2:80") == ("10.0.0.1", 5, "10.0.0.2", 80)
    assert lidds2021.parse_line("garbage") is None
    assert lidds2021.dest_class("8.8.8.8") == "world"
    assert lidds2021.dest_class("127.0.0.1") == "loopback"
    assert lidds2021.dest_class("172.17.0.1") == "private"


def test_benign_recording_converts(tmp_path):
    path = make_recording(tmp_path, "normal_a", benign_lines(), None)
    frame, info = lidds2021.convert_recording(path, "CVE-2020-9484", {"CVE-2020-9484": "rce_shell"})
    assert info["lines"] == 120
    assert info["file_with_path"] == info["file_total"] == 30  # entry openat skipped, exit parsed
    assert info["net_with_tuple"] == info["net_total"] == 30
    assert set(frame["event_type"]) == {"file_access", "net_accept"}
    assert not frame["is_attack"].any()
    assert (frame["label"] == "benign").all()
    accepts = frame[frame["event_type"] == "net_accept"]
    assert (accepts["dest_class"] == "private").all()
    assert str(frame["ts"].dtype).startswith("datetime64")


def test_exploit_recording_labels_by_time_and_builds_tree(tmp_path):
    path = make_recording(tmp_path, "attack_a", exploit_lines(), exploit_at=19.5)
    frame, info = lidds2021.convert_recording(path, "CVE-2020-9484", {"CVE-2020-9484": "rce_shell"})
    assert info["label"] == "rce_shell"
    start = pd.Timestamp(T0 + 19.5, unit="s", tz="UTC")
    assert (frame.loc[frame["ts"] >= start, "label"] == "rce_shell").all()
    assert (frame.loc[frame["ts"] < start, "label"] == "benign").all()
    assert (frame.loc[frame["is_attack"], "label_source"] == "exploit_time").all()
    assert frame.loc[frame["is_attack"], "technique_ids"].map(lambda t: t == ["CVE-2020-9484"]).all()

    shell = frame[frame["event_type"] == "process_exec"].iloc[0]
    assert shell["binary"] == "/bin/sh"
    # nginx started before the recording: linked through its synthetic exec id
    assert shell["ppid"] == 100 and shell["parent_binary"] == "nginx"
    assert shell["parent_exec_id"] == "attack_a:100:0"
    assert (frame.loc[frame["pid"] == 100, "exec_id"] == "attack_a:100:0").all()
    child = frame[(frame["pid"] == 200) & (frame["event_type"] != "process_exec")]
    assert (child["exec_id"] == shell["exec_id"]).all()
    assert set(child["event_type"]) == {"file_access", "net_connect", "priv_change", "process_exit"}
    assert child.loc[child["event_type"] == "net_connect", "dest_class"].iloc[0] == "world"


def test_unmapped_exploit_stays_benign_but_flags_window(tmp_path):
    path = make_recording(tmp_path, "attack_a", exploit_lines(), exploit_at=19.5)
    frame, info = lidds2021.convert_recording(path, "CWE-89-SQL-injection", {"CWE-89-SQL-injection": None})
    assert info["label"] is None
    assert not frame["is_attack"].any()
    assert frame["in_attack_window"].any()


def test_lidds_cli_and_build_dataset(tmp_path):
    root = tmp_path / "lidds"
    lidds_tree(root)
    out = tmp_path / "out"
    result = subprocess.run([sys.executable, "-m", "importers.lidds2021", str(root), "--out", str(out),
                             "--split-mode", "original"], cwd=HERE, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    splits = json.loads((out / "splits.json").read_text())
    assert sorted(splits.values()) == ["test", "test", "train", "val"]
    report = json.loads((out / "import_report.json").read_text())["CVE-2020-9484"]
    assert report["recordings"] == 4 and report["exploit_recordings"] == 1

    labelled = pd.read_parquet(out / "CVE-2020-9484.parquet")
    assert labelled["event_id"].is_unique
    windows, _ = build(labelled, splits, set(), window_s=10, stride_s=5, min_attack_events=1)
    assert set(windows["split"]) == {"train", "val", "test"}
    attack = windows[windows["is_attack"] == 1]
    assert len(attack) and (attack["y_primary"] == "rce_shell").all()
    assert (attack["split"] == "test").all()


def adfa_tree(root: Path) -> None:
    for folder, files in {
        "Training_Data_Master": {"UTD-0001": "3 4 5 6 3 4", "UTD-0002": "5 6 102"},
        "Validation_Data_Master": {"UVD-0001": "3 3 4"},
        "Attack_Data_Master/Web_Shell_1": {"UAD-WS1-1": "11 102 63 3"},
        "Attack_Data_Master/Hydra_SSH_2": {"UAD-H-1": "102 102 3"},
    }.items():
        (root / folder).mkdir(parents=True)
        for name, text in files.items():
            (root / folder / f"{name}.txt").write_text(text + " \n")


def test_adfa_collect(tmp_path):
    adfa_tree(tmp_path)
    class_map = {"Web_Shell": "rce_shell", "Hydra_SSH": None}
    traces = adfa_ld.collect(tmp_path, class_map, adfa_ld.load_names()).set_index("trace_id")
    assert len(traces) == 5
    first = traces.loc["adfa_ld:Training_Data_Master/UTD-0001"]
    assert first["split"] == "train" and first["label"] == "benign" and first["length"] == 6
    assert list(first["tokens"][:4]) == ["read", "write", "open", "close"]
    shell = traces.loc["adfa_ld:Web_Shell_1/UAD-WS1-1"]
    assert shell["label"] == "rce_shell" and shell["is_attack"]
    assert list(shell["tokens"]) == ["execve", "socketcall", "dup2", "read"]
    assert shell["split"] == adfa_ld.instance_split("Web_Shell_1")
    assert traces.loc["adfa_ld:Hydra_SSH_2/UAD-H-1", "label"] == "unmapped"
    assert traces.loc["adfa_ld:Validation_Data_Master/UVD-0001", "split"] == "val"


def test_adfa_cli(tmp_path):
    adfa_tree(tmp_path / "adfa")
    out = tmp_path / "out"
    result = subprocess.run([sys.executable, "-m", "importers.adfa_ld", str(tmp_path / "adfa"), "--out", str(out)],
                            cwd=HERE, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    report = json.loads((out / "import_report.json").read_text())
    assert report["traces"] == 5 and report["unknown_syscall_numbers"] == []
    assert len(pd.read_parquet(out / "traces.parquet")) == 5


def test_class_map_uses_known_classes():
    from features import CLASS_PRIORITY

    data = json.loads((HERE / "importers" / "class_map.json").read_text())
    for dataset in ("lidds2021", "adfa_ld"):
        for label in data[dataset].values():
            assert label is None or label in CLASS_PRIORITY


def test_lidds_default_split_is_by_recording(tmp_path):
    root = tmp_path / "lidds"
    lidds_tree(root)
    out = tmp_path / "out"
    result = subprocess.run([sys.executable, "-m", "importers.lidds2021", str(root), "--out", str(out)],
                            cwd=HERE, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    splits = json.loads((out / "splits.json").read_text())
    assert splits == {run_id: lidds2021.recording_split(run_id) for run_id in splits}
    report = json.loads((out / "import_report.json").read_text())["CVE-2020-9484"]
    assert sum(report["exploit_recordings_by_split"].values()) == 1
