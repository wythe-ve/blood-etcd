"""Run live KV conformance against a disposable single-member etcd v3 cluster."""

import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


SOURCE = Path(__file__).resolve().parent.parent
LOOPBACK = "127.0.0.1"

CERT_PROFILES = """\
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1
[client]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
"""


def issue_certificates(pki):
    pki.mkdir()
    (pki / "profiles.cnf").write_text(CERT_PROFILES, encoding="ascii")

    def openssl(*args):
        result = subprocess.run(
            ("openssl", *args), cwd=pki, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode:
            raise RuntimeError(f"OpenSSL {args[0]} failed: {result.stderr.strip()}")

    def request(role, *args):
        openssl(
            "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-sha256", "-config", "profiles.cnf", "-subj", f"/CN=blood-etcd-live-{role}",
            "-keyout", f"{role}.key", *args,
        )

    request("ca", "-x509", "-days", "1", "-extensions", "ca", "-out", "ca.crt")
    for role in ("server", "client"):
        request(role, "-out", f"{role}.csr")
        openssl(
            "x509", "-req", "-in", f"{role}.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "1", "-sha256", "-extfile", "profiles.cnf",
            "-extensions", role, "-out", f"{role}.crt",
        )


def copy_package(work):
    (work / "src").mkdir(parents=True)
    (work / "c").mkdir()
    (work / "examples").mkdir()
    for path in ("workspace.blood", "package.blood", "package.lock", "c/etcd_tls.c",
                 "examples/package.blood", "examples/main.blood"):
        shutil.copyfile(SOURCE / path, work / path)
    for path in (SOURCE / "src").glob("*.blood"):
        if not path.name.endswith("_tests.blood"):
            shutil.copyfile(path, work / "src" / path.name)
    shutil.copyfile(SOURCE / "integration/live_tests.blood", work / "src/live_tests.blood")


@contextmanager
def running_etcd(root, pki, env):
    # Reserve both ports together for distinct ephemeral assignments. etcd
    # must bind them itself, so release them just before launching it.
    with socket.socket() as client, socket.socket() as peer:
        client.bind((LOOPBACK, 0))
        peer.bind((LOOPBACK, 0))
        endpoint = f"https://{LOOPBACK}:{client.getsockname()[1]}"
        peer_url = f"http://{LOOPBACK}:{peer.getsockname()[1]}"
        cmd = (
            "etcd", "--name=live", f"--data-dir={root / 'data'}",
            f"--listen-client-urls={endpoint}", f"--advertise-client-urls={endpoint}",
            f"--listen-peer-urls={peer_url}", f"--initial-advertise-peer-urls={peer_url}",
            f"--initial-cluster=live={peer_url}", f"--initial-cluster-token={root.name}",
            "--initial-cluster-state=new", "--client-cert-auth=true",
            f"--trusted-ca-file={pki / 'ca.crt'}", f"--cert-file={pki / 'server.crt'}",
            f"--key-file={pki / 'server.key'}",
        )
    with (root / "etcd.log").open("wb") as log, subprocess.Popen(
        cmd, cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=log,
        stderr=subprocess.STDOUT, start_new_session=True,
    ) as server:
        try:
            yield server, endpoint
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


def wait_for_health(server, ctl):
    deadline = time.monotonic() + 15
    last = "no etcdctl response"
    while (remaining := deadline - time.monotonic()) > 0:
        if server.poll() is not None:
            raise RuntimeError(f"etcd exited during startup (status {server.returncode})")
        try:
            reply = ctl("endpoint", "health", timeout=min(remaining, 2))
            if reply.returncode == 0 and server.poll() is None:
                return
            last = (reply.stderr or reply.stdout).strip()
        except subprocess.TimeoutExpired:
            last = "etcdctl endpoint health timed out"
        time.sleep(min(0.1, max(0, deadline - time.monotonic())))
    raise RuntimeError(f"etcd did not become healthy: {last}")


def verify_store(ctl):
    reply = ctl("--write-out=json", "get", "/live/", "--prefix")
    if reply.returncode:
        raise RuntimeError(f"etcdctl get failed: {reply.stderr.strip()}")
    rows = {base64.b64decode(row["key"]): row for row in json.loads(reply.stdout).get("kvs", [])}
    actual = {key: base64.b64decode(row["value"]) for key, row in rows.items()}
    expected = {b"/live/cas": b"current", b"/live/page0": b"outside"}
    for suffix in (b"a", b"a/deep", b"aa", b"middle", b"z-last"):
        expected[b"/live/page/" + suffix] = b"seed"
    if actual != expected:
        raise RuntimeError(f"unexpected live KV state: {actual!r}; expected {expected!r}")
    cas = rows[b"/live/cas"]
    if int(cas["version"]) != 2 or int(cas["mod_revision"]) <= int(cas["create_revision"]):
        raise RuntimeError(f"etcdctl did not observe exactly one create and one update: {cas!r}")


def live(root):
    work = root / "package"
    pki = root / "pki"
    copy_package(work)
    blood_env = dict(os.environ, BLOOD_DB=str(root / "blood-db"), BLOOD_NO_VERDICT_CACHE="1", TMPDIR=str(root))
    # Resolve the locked dependencies and typecheck before starting the server.
    for args in (("pkg", "fetch"), ("check",)):
        subprocess.run(
            ("blood", "--no-color", *args), cwd=work, env=blood_env,
            stdin=subprocess.DEVNULL, check=True, timeout=180,
        )
    issue_certificates(pki)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ETCD_", "ETCDCTL_"))}
    env.update(ETCDCTL_API="3", NO_PROXY=LOOPBACK, no_proxy=LOOPBACK, TMPDIR=str(root))
    with running_etcd(root, pki, env) as (server, endpoint):
        def ctl(*args, authenticated=True, timeout=3):
            credentials = (f"--cert={pki / 'client.crt'}", f"--key={pki / 'client.key'}") if authenticated else ()
            return subprocess.run(
                ("etcdctl", f"--endpoints={endpoint}", "--insecure-transport=false",
                 f"--cacert={pki / 'ca.crt'}", "--dial-timeout=500ms", "--command-timeout=1s",
                 *credentials, *args), cwd=root, env=env, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=timeout,
            )

        wait_for_health(server, ctl)
        if ctl("get", "/live/cas", authenticated=False).returncode == 0:
            raise RuntimeError("etcd accepted a request without a client certificate")
        subprocess.run(
            ("blood", "--no-color", "--frozen", "test", "src/live_tests.blood"), cwd=work,
            env=dict(blood_env, BLOOD_ETCD_LIVE_ENDPOINT=endpoint, BLOOD_ETCD_LIVE_PKI=str(pki)),
            stdin=subprocess.DEVNULL, check=True, timeout=180,
        )
        verify_store(ctl)


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="blood-etcd-live-") as temp:
        root = Path(temp)
        try:
            live(root)
        except BaseException:
            log_path = root / "etcd.log"
            if log_path.is_file():
                with log_path.open("rb") as log:
                    log.seek(max(0, log_path.stat().st_size - 16_384))
                    print(log.read().decode(errors="replace"), file=sys.stderr, end="")
            raise


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    main()
