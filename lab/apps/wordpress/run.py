#!/usr/bin/env python3
"""Record one run of normal WordPress use: visitors, an editor and an operator.

    python run.py --duration 240 --seed 1

Needs only the standard library and kubectl. Installs the application on first
use. Writes runs/<run_id>/runlog.jsonl and manifest.json, which
detection/dataset (collect.py, label.py) reads. Nothing in a run is an attack.
"""

from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import random
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "traffic"))
from runlog import Activity, RunLog, utc_now  # noqa: E402

NAMESPACE = "hydranet-wordpress"
PORT = 18080
URL = f"http://127.0.0.1:{PORT}"
WORDS = "summer guide recipe travel winter notes update garden music review photo market river city".split()
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")

# Read-only commands of an operator looking around.
SESSIONS = {
    "wordpress": ["ls -la /var/www/html/wp-content", "df -h", "php -v", "apache2ctl -t", "tail -n 5 /etc/apache2/apache2.conf",
                  "du -sh /var/www/html/wp-content/uploads", "php -m", "id", "cat /etc/os-release"],
    "mariadb": ["ls /var/lib/mysql", "df -h", "mariadb --version", "id", "cat /etc/os-release"],
}


def kubectl(context: str | None, *args: str, text: str | None = None, check: bool = True) -> str:
    command = ["kubectl", *(["--context", context] if context else []), *args]
    done = subprocess.run(command, input=text, capture_output=True, text=True, timeout=240)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(command[:6])}: {done.stderr.strip()[:300]}")
    return done.stdout


class Forward:
    """kubectl port-forward that comes back after a Pod is replaced."""

    def __init__(self, context: str | None) -> None:
        self.command = ["kubectl", *(["--context", context] if context else []), "-n", NAMESPACE, "port-forward",
                        "svc/wordpress", f"{PORT}:80"]
        self.stop = threading.Event()
        self.process: subprocess.Popen | None = None
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        while not self.stop.is_set():
            self.process = subprocess.Popen(self.command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.process.wait()
            self.stop.wait(1)

    def restart(self) -> None:
        if self.process:
            self.process.terminate()

    def close(self) -> None:
        self.stop.set()
        self.restart()
        self.thread.join(5)


class Browser:
    def __init__(self, stats: dict) -> None:
        self.stats = stats
        self.open = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())).open

    def get(self, path: str, data: dict | bytes | None = None, headers: dict | None = None) -> str:
        body = urllib.parse.urlencode(data).encode() if isinstance(data, dict) else data
        self.stats["requests"] += 1
        try:
            with self.open(urllib.request.Request(URL + path, body, headers or {}), timeout=30) as answer:
                return answer.read().decode(errors="replace")
        except urllib.error.HTTPError as err:
            if err.code >= 500:
                self.stats["failed"] += 1
            return ""
        except OSError:
            self.stats["failed"] += 1
            return ""


def install(context: str | None) -> str:
    """Create the application if needed. Returns the admin password."""
    kubectl(context, "create", "namespace", NAMESPACE, check=False)
    if not kubectl(context, "-n", NAMESPACE, "get", "secret", "wordpress", "--ignore-not-found"):
        kubectl(context, "-n", NAMESPACE, "create", "secret", "generic", "wordpress",
                f"--from-literal=db={secrets.token_hex(12)}", f"--from-literal=admin={secrets.token_hex(12)}")
    kubectl(context, "apply", "-f", str(HERE / "k8s.yaml"))
    for kind in ("statefulset/mariadb", "deployment/wordpress"):
        kubectl(context, "-n", NAMESPACE, "rollout", "status", kind, "--timeout=230s")
    encoded = kubectl(context, "-n", NAMESPACE, "get", "secret", "wordpress", "-o", "jsonpath={.data.admin}")
    return base64.b64decode(encoded).decode()


def wait_until_up(password: str) -> None:
    browser = Browser({"requests": 0, "failed": 0})
    for _ in range(60):
        page = browser.get("/wp-admin/install.php")
        if "already installed" in page.lower():
            return
        if "step=1" in page or "language" in page:
            browser.get("/wp-admin/install.php?step=2", {
                "weblog_title": "Lab", "user_name": "admin", "admin_password": password, "admin_password2": password,
                "admin_email": "admin@example.com", "blog_public": "0", "language": ""})
        time.sleep(2)
    raise RuntimeError("WordPress did not come up")


def visitor(rng: random.Random, stop: threading.Event, pace: float, stats: dict) -> None:
    browser = Browser(stats)
    while not stop.wait(rng.expovariate(1 / pace)):
        page = browser.get("/")
        for asset in rng.sample(assets := re.findall(r"/wp-(?:includes|content)/[\w./-]+\.(?:css|js|png)", page),
                                min(4, len(assets))):
            browser.get(asset)
        choice = rng.random()
        if choice < .5:
            browser.get(f"/?p={rng.randint(1, 60)}")
        elif choice < .7:
            browser.get(f"/?s={rng.choice(WORDS)}")
        elif choice < .78:
            browser.get("/?feed=rss2")
        elif choice < .86:
            browser.get("/wp-json/wp/v2/posts")
        elif choice < .92:
            browser.get(f"/{rng.choice(WORDS)}-{rng.randint(1, 999)}")  # mostly not found
        else:
            browser.get("/wp-comments-post.php", {
                "comment": " ".join(rng.choices(WORDS, k=8)) + str(rng.random()), "author": rng.choice(WORDS),
                "email": f"{rng.choice(WORDS)}@example.com", "comment_post_ID": "1", "comment_parent": "0"})


def editor(rng: random.Random, stop: threading.Event, pace: float, stats: dict, password: str) -> None:
    while not stop.wait(rng.uniform(.3, 1) * pace):
        browser = Browser(stats)
        browser.get("/wp-login.php")
        browser.get("/wp-login.php", {"log": "admin", "pwd": password, "testcookie": "1", "wp-submit": "Log In"})
        nonce = re.search(r'createNonceMiddleware\(\s*"(\w+)"', browser.get("/wp-admin/post-new.php"))
        if not nonce:
            stats["editor_failed"] += 1
            continue
        headers = {"X-WP-Nonce": nonce[1], "Content-Type": "application/json"}
        for _ in range(rng.randint(1, 3)):
            if stop.wait(rng.uniform(1, 5)):
                return
            choice = rng.random()
            if choice < .5:
                browser.get("/wp-json/wp/v2/posts", json.dumps({
                    "title": " ".join(rng.choices(WORDS, k=3)), "content": " ".join(rng.choices(WORDS, k=60)),
                    "status": "publish"}).encode(), headers)
            elif choice < .75:
                browser.get("/wp-json/wp/v2/media", PNG, {
                    "X-WP-Nonce": nonce[1], "Content-Type": "image/png",
                    "Content-Disposition": f'attachment; filename="{rng.choice(WORDS)}.png"'})
            else:
                browser.get(rng.choice(["/wp-admin/", "/wp-admin/edit.php", "/wp-admin/plugins.php",
                                        "/wp-admin/upload.php", "/wp-admin/site-health.php", "/wp-admin/themes.php"]))
        stats["editor_sessions"] += 1


def operate(rng: random.Random, name: str, run_id: str, context: str | None, log: RunLog, forward: Forward) -> None:
    kind, _, workload = name.partition(":")
    pod = kubectl(context, "-n", NAMESPACE, "get", "pods", "-l", f"app={workload}", "--field-selector=status.phase=Running",
                  "-o", "jsonpath={.items[0].metadata.name}")
    activity = Activity(run_id, "operator", kind, NAMESPACE, hard_negative=True, workload=workload)
    try:
        if kind == "admin_exec_session":
            activity.pod = pod
            shell = rng.random() < .5
            for command in rng.sample(SESSIONS[workload], rng.randint(2, 4)):
                activity.commands.append(command)
                kubectl(context, "-n", NAMESPACE, "exec", pod, "--",
                        *(["sh", "-c", command] if shell else command.split()), check=False)
                time.sleep(rng.uniform(.5, 3))
        elif kind == "manual_backup":
            activity.pod = pod
            activity.commands = ['mariadb-dump -uwordpress -p"$MARIADB_PASSWORD" wordpress']
            kubectl(context, "-n", NAMESPACE, "exec", pod, "--", "sh", "-c", activity.commands[0] + " >/dev/null")
        elif kind == "rollout_restart":
            target = f"statefulset/{workload}" if workload == "mariadb" else f"deployment/{workload}"
            kubectl(context, "-n", NAMESPACE, "rollout", "restart", target)
            kubectl(context, "-n", NAMESPACE, "rollout", "status", target, "--timeout=200s")
            forward.restart()
        elif kind == "pod_delete":
            activity.pod = pod
            kubectl(context, "-n", NAMESPACE, "delete", "pod", pod)
            forward.restart()
    except (RuntimeError, subprocess.TimeoutExpired) as err:
        activity.status, activity.detail = "failed", str(err)[:300]
    activity.ts_end = utc_now()
    log.write(activity)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--duration", type=int, default=240, help="seconds")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--context", help="kubectl context")
    parser.add_argument("--runs-dir", type=Path, default=HERE / "runs")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    password = install(args.context)
    forward = Forward(args.context)
    stop = threading.Event()
    stats = {"requests": 0, "failed": 0, "editor_sessions": 0, "editor_failed": 0}
    try:
        wait_until_up(password)
        start = utc_now()
        run_id = f"{start[:19].replace('-', '').replace(':', '')}Z-wp{args.seed}"
        log = RunLog(args.runs_dir / run_id / "runlog.jsonl")
        # Load, editing and operations differ from run to run.
        visitors, pace = rng.randint(1, 5), rng.uniform(1.5, 6)
        threads = [threading.Thread(target=visitor, args=(random.Random(rng.random()), stop, pace, stats))
                   for _ in range(visitors)]
        threads.append(threading.Thread(target=editor, args=(random.Random(rng.random()), stop,
                                                             rng.uniform(15, 50), stats, password)))
        operations = ["admin_exec_session:wordpress", "admin_exec_session:mariadb", "manual_backup:mariadb",
                      rng.choice(["rollout_restart:wordpress", "pod_delete:wordpress"])]
        if rng.random() < .4:
            operations.append("rollout_restart:mariadb")
        operations += rng.choices(operations[:2], k=rng.randint(0, 2))
        rng.shuffle(operations)
        for thread in threads:
            thread.start()
        began = time.monotonic()
        times = sorted(rng.uniform(.05, .85) * args.duration for _ in operations)
        for at, name in zip(times, operations, strict=True):
            time.sleep(max(0, began + at - time.monotonic()))
            operate(rng, name, run_id, args.context, log, forward)
        time.sleep(max(0, began + args.duration - time.monotonic()))
        stop.set()
        for thread in threads:
            thread.join(40)
        log.write(Activity(run_id, "user_traffic", "visitors_and_editor", NAMESPACE, ts_start=start, ts_end=utc_now()))
        manifest = {"run_id": run_id, "seed": args.seed, "ts_start": start, "ts_end": utc_now(), "visitors": visitors,
                    "pace_s": round(pace, 2), "operations": operations, "stats": stats}
        (args.runs_dir / run_id / "manifest.json").write_text(json.dumps(manifest, indent=2))
        print(json.dumps(manifest))
    finally:
        stop.set()
        forward.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
