"""Launch the Blood TLS tests or serve one loopback connection for them."""

import argparse
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile


SCRIPT = Path(__file__).resolve()
SOCKET_TIMEOUT = 2


def openssl(*args, cwd=None):
    # Keep certificate generation out of the peer's stdout protocol.
    try:
        subprocess.run(("openssl", *args), cwd=cwd, check=True, timeout=5,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as err:
        if err.output:
            sys.stderr.buffer.write(err.output)
        raise


def issue(directory, name, cn, san=None):
    cert, key = directory / f"{name}.crt", directory / f"{name}.key"
    extensions = ["-addext", f"subjectAltName={san}"] if san else []
    openssl("req", "-x509", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1", "-subj", f"/CN={cn}", "-out", cert.name, "-keyout", key.name,
            *extensions, cwd=directory)
    return cert, key


def launch():
    fixtures = SCRIPT.parent
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        work = root / "package"
        src = work / "src"
        src.mkdir(parents=True)
        shutil.copyfile(fixtures.parent / "src" / "tls_ffi.blood", src / "tls_ffi.blood")
        for name in ("tls_interop_tests.blood", "tls_interop.blood"):
            shutil.copyfile(fixtures / name, src / name)
        shutil.copyfile(fixtures / "tls_package.blood", work / "package.blood")
        for name in ("etcd_tls.c", "tls_observers.c"):
            shutil.copyfile(fixtures / name, work / name)

        issue(work, "client", "client.etcd.test")
        openssl("pkcs8", "-topk8", "-in", "client.key", "-out", "encrypted.key",
                "-passout", "pass:secret", cwd=work)
        env = dict(os.environ, BLOOD_DB=str(root / "blood-db"), BLOOD_NO_VERDICT_CACHE="1", ETCD_TLS_PEER=str(SCRIPT))
        for args in (
            ("--all-errors", "check"),
            # The etcd package lints the TLS bindings with their production callers.
            ("lint", "src/tls_interop.blood", "src/tls_interop_tests.blood"),
            ("build", "etcd.tls_interop.main", "-o", "tls-input"),
            ("test", "src/tls_interop_tests.blood"),
        ):
            subprocess.run(("blood", "--no-color", *args), cwd=work, env=env, check=True)


def serve(raw, context, mode):
    if mode == "silent":
        received = False
        while raw.recv(4096):
            received = True
        return "silent" if received else "empty"

    try:
        with context.wrap_socket(raw, server_side=True, suppress_ragged_eofs=False) as stream:
            if mode == "abrupt":
                return "abrupt"
            while stream.recv(4096):
                pass
            return "clean"
    except ssl.SSLEOFError:
        return "eof"
    except ssl.SSLError as err:
        if err.reason and "_ALERT_" in err.reason:
            return "rejected"
        raise


def peer(mode, directory, cn, san):
    names = []

    def record_name(_stream, server_name, _context):
        names.append(server_name or "-")

    context = None
    if mode != "silent":
        cert, key = issue(directory, "server", cn, None if san == "-" else san)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.load_verify_locations("client.crt")
        context.verify_mode = ssl.CERT_REQUIRED
        if mode != "no-alpn":
            context.set_alpn_protocols(["h2"])
        context.num_tickets = 0
        context.set_servername_callback(record_name)

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(SOCKET_TIMEOUT)
        print(listener.getsockname()[1], flush=True)
        raw, _ = listener.accept()
        with raw:
            raw.settimeout(SOCKET_TIMEOUT)
            outcome = serve(raw, context, mode)
    reported = "-" if mode == "silent" else ",".join(names)
    print(f"{reported}|{outcome}", flush=True)


def main():
    if len(sys.argv) == 1:
        launch()
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("tls", "abrupt", "silent", "no-alpn"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("cn")
    parser.add_argument("san")
    args = parser.parse_args()
    peer(args.mode, args.directory, args.cn, args.san)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        print(error, file=sys.stderr)
        sys.exit(error.returncode if error.returncode > 0 else 128 - error.returncode)
