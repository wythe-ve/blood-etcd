"""Run the Blood consumer against memory and disposable mTLS etcd clusters."""

import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
from queue import Empty, Queue
import select
import shutil
import signal
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time
from urllib.parse import urlsplit

from live import LOOPBACK, SOURCE, copy_package, interrupted, issue_certificates, running_etcd, wait_for_health


COMMON = (
    "range", "overwrite", "exact", "prefix", "limited", "missing", "delete", "txn",
    "success", "empty", "duplicate", "ops128", "ops138", "medium", "headroom", "over",
)
REQUEST_LIMIT = 1_572_864


def build_consumer(root):
    work = root / "consumer"
    copy_package(work)
    shutil.copyfile(SOURCE / "integration/compat.blood", work / "src/compat.blood")
    executable = work / "compat"
    env = dict(os.environ, BLOOD_DB=str(root / "blood-db"), BLOOD_NO_VERDICT_CACHE="1", TMPDIR=str(root))
    for args in (("pkg", "fetch"), ("build", "etcd.compat.main", "-o", str(executable))):
        subprocess.run(("blood", "--no-color", *args), cwd=work, env=env,
                       stdin=subprocess.DEVNULL, check=True, timeout=180)
    return executable


def require_success(case, result):
    if result.returncode:
        raise RuntimeError(f"{case}: consumer exited {result.returncode}\n{result.stdout}{result.stderr}")


def run_case(executable, endpoint, pki, case):
    result = subprocess.run((executable, endpoint, pki, case), stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=20)
    require_success(case, result)


@contextmanager
def cluster(root, pki, *, request_limit=REQUEST_LIMIT, quota=None):
    root.mkdir()
    env = {key: value for key, value in os.environ.items() if not key.startswith(("ETCD_", "ETCDCTL_"))}
    env.update(ETCDCTL_API="3", NO_PROXY=LOOPBACK, no_proxy=LOOPBACK,
               ETCD_MAX_REQUEST_BYTES=str(request_limit))
    if quota is not None:
        env["ETCD_QUOTA_BACKEND_BYTES"] = str(quota)
    try:
        with running_etcd(root, pki, env) as (server, endpoint):
            def ctl(*args, data=None, timeout=4):
                return subprocess.run(
                    ("etcdctl", f"--endpoints={endpoint}", "--insecure-transport=false",
                     f"--cacert={pki / 'ca.crt'}", f"--cert={pki / 'client.crt'}",
                     f"--key={pki / 'client.key'}", "--dial-timeout=500ms",
                     "--command-timeout=2s", *args), cwd=root, env=env,
                    input=data, stdin=subprocess.DEVNULL if data is None else None,
                    text=True, capture_output=True, timeout=timeout,
                )

            wait_for_health(server, ctl)
            yield endpoint, ctl
    except Exception:
        log_path = root / "etcd.log"
        if log_path.exists():
            with log_path.open("rb") as log:
                log.seek(max(0, log_path.stat().st_size - 16_384))
                print(log.read().decode(errors="replace"), file=sys.stderr, end="")
        raise


def rows(ctl, key, *args):
    reply = ctl("--write-out=json", "get", key, *args)
    if reply.returncode:
        raise RuntimeError(f"etcdctl get {key}: {reply.stderr.strip()}")
    return json.loads(reply.stdout).get("kvs", [])


def verify_row(ctl, key, value=None, version=None):
    actual = rows(ctl, key)
    if value is None:
        ok = not actual
    else:
        ok = (len(actual) == 1 and base64.b64decode(actual[0]["value"]) == value
              and (version is None or int(actual[0]["version"]) == version))
    if not ok:
        raise RuntimeError(f"etcdctl observed unexpected value or version for {key}")


class FaultProxy(ThreadingTCPServer):
    """Relay opaque TLS records and interrupt the first armed exchange."""
    daemon_threads = True

    def __init__(self, endpoint, case):
        self.upstream = (LOOPBACK, urlsplit(endpoint).port)
        self.case = case
        self.armed = Event()
        self.dropped = Event()
        self.done = Event()
        self.attempts = 0
        super().__init__((LOOPBACK, 0), Relay)

    def verify_request(self, request, address):
        if not self.armed.is_set():
            return True
        self.attempts += 1
        return self.case not in ("bounded", "offline")


class Relay(BaseRequestHandler):
    def handle(self):
        proxy = self.server
        client = self.request
        sent_after_arm = False
        try:
            with socket.create_connection(proxy.upstream, timeout=3) as upstream:
                while not proxy.done.is_set():
                    if proxy.case == "offline" and proxy.armed.is_set():
                        client.shutdown(socket.SHUT_RDWR)
                        proxy.dropped.set()
                        return
                    ready, _, _ = select.select((client, upstream), (), (), 0.05)
                    for source in ready:
                        chunk = source.recv(65536)
                        if not chunk:
                            return
                        if source is client:
                            sent_after_arm |= proxy.armed.is_set()
                            upstream.sendall(chunk)
                        elif sent_after_arm and not proxy.dropped.is_set():
                            # Leave TLS end to end; stop at the first server
                            # traffic after the client sends its armed request.
                            proxy.dropped.set()
                            if proxy.case == "timeout":
                                proxy.done.wait()
                            return
                        else:
                            client.sendall(chunk)
        except OSError:
            if not proxy.done.is_set():
                raise


def fault(executable, endpoint, pki, ctl, case):
    with FaultProxy(endpoint, case) as proxy:
        worker = Thread(target=proxy.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        address = f"https://{LOOPBACK}:{proxy.server_address[1]}"
        try:
            with subprocess.Popen((executable, address, pki, case), stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as client:
                armed = Queue(maxsize=1)
                reader = Thread(target=lambda: armed.put(client.stdout.readline()), daemon=True)
                reader.start()
                try:
                    try:
                        ready = armed.get(timeout=8)
                    except Empty as exc:
                        raise RuntimeError(f"{case}: consumer did not arm the proxy") from exc
                    if ready != "armed\n":
                        raise RuntimeError(f"{case}: expected arm signal; got {ready!r}")
                    proxy.armed.set()
                    if case == "offline" and not proxy.dropped.wait(2):
                        raise RuntimeError("offline: established connection did not close")
                    start = time.monotonic()
                    out, err = client.communicate(input="go", timeout=8)
                    elapsed = time.monotonic() - start
                finally:
                    if client.poll() is None:
                        client.kill()
                        client.wait()
            require_success(case, subprocess.CompletedProcess(client.args, client.returncode, out, err))
            expected_attempts = {
                "lost": 1, "retry": 1, "snapshot_retry": 1,
                "bounded": 1, "no_retry": 0, "timeout": 0,
            }
            if not proxy.dropped.is_set() or (case in expected_attempts and proxy.attempts != expected_attempts[case]):
                raise RuntimeError(f"{case}: fault not exercised as expected (reconnections: {proxy.attempts})")
            if case == "timeout" and not 0.5 <= elapsed < 3:
                raise RuntimeError(f"timeout: 750 ms deadline returned after {elapsed:.2f} seconds")
            verify_row(ctl, case, b"attempt" if case == "lost" else None, version=1)
        finally:
            proxy.done.set()
            proxy.shutdown()
            worker.join()


def live_cases(root, executable, pki):
    with cluster(root / "standard", pki) as (endpoint, ctl):
        for case in COMMON:
            run_case(executable, endpoint, pki, case)
        verify_row(ctl, "put", b"789", version=3)
        verify_row(ctl, "txn01", b"02", version=2)
        verify_row(ctl, "del11")
        verify_row(ctl, "dupkey")
        verify_row(ctl, "ops138/0")
        verify_row(ctl, "medium", b"a" * 131_072)
        verify_row(ctl, "headroom", b"a" * (REQUEST_LIMIT - 256))
        verify_row(ctl, "over")
        direct = ctl("put", "direct-headroom", data="a" * (REQUEST_LIMIT - 256))
        if direct.returncode:
            raise RuntimeError(f"etcdctl rejected the request with 256 bytes of headroom: {direct.stderr}")
        direct = ctl("put", "direct-over", data="a" * (REQUEST_LIMIT + 100))
        if direct.returncode == 0 or "request is too large" not in direct.stderr:
            raise RuntimeError(f"etcdctl did not reject the oversized request: {direct.stderr}")
        for case in ("lost", "retry", "snapshot_retry", "offline", "bounded", "no_retry", "timeout"):
            fault(executable, endpoint, pki, ctl, case)

    with cluster(root / "pages", pki, request_limit=10_240) as (endpoint, ctl):
        run_case(executable, endpoint, pki, "page50")
        if len(rows(ctl, "chunk", "--prefix", "--keys-only")) != 50:
            raise RuntimeError("etcdctl did not observe all 50 paginated keys")
    with cluster(root / "small", pki, request_limit=256) as (endpoint, ctl):
        run_case(executable, endpoint, pki, "small_limit")
        verify_row(ctl, "small_limit")
    with cluster(root / "large", pki, request_limit=7 * 1024**2) as (endpoint, ctl):
        for case in ("default_send", "large", "default_recv"):
            run_case(executable, endpoint, pki, case)
        verify_row(ctl, "default_send")
        verify_row(ctl, "large", b"a" * (5 * 1024**2))
    with cluster(root / "quota", pki, quota=1_920_204) as (endpoint, ctl):
        run_case(executable, endpoint, pki, "quota1")
        # Quota admission uses the committed bbolt size, not the MVCC view.
        deadline = time.monotonic() + 5
        while True:
            status = ctl("--write-out=json", "endpoint", "status")
            status.check_returncode()
            if json.loads(status.stdout)[0]["Status"]["dbSize"] >= 1_200_000:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("first quota write did not reach the backend")
            time.sleep(0.05)
        run_case(executable, endpoint, pki, "quota2")
        verify_row(ctl, "quota1", b"a" * 1_200_000)
        verify_row(ctl, "quota2")


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="blood-etcd-compat-") as temp:
        root = Path(temp)
        executable = build_consumer(root)
        for case in (*COMMON, "page50"):
            run_case(executable, "memory", "-", case)
        pki = root / "pki"
        issue_certificates(pki)
        live_cases(root, executable, pki)
    print("Memory and live etcd compatibility checks passed")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    main()
