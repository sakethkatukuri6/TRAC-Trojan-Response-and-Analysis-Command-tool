"""Optional real Nginx/TLS upload check, with a buffering negative control.

Requires local nginx and openssl executables; neither is installed or changed.
Uses loopback ports, disposable configuration/data, and harmless bytes only.
"""
import argparse
import io
import json
from pathlib import Path
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager

import httpx

ROOT = Path(__file__).resolve().parents[3]
PAYLOAD = b"TRAC-PROXY-STREAMING-BENIGN-TEST!\n" * 50000
SPOOL_WARNING = "a client request body is buffered to a temporary file"
HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


@contextmanager
def console_server():
    process = subprocess.Popen(
        [sys.executable, str(Path(__file__).with_name("serve_console.py"))],
        cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, creationflags=HIDDEN,
    )
    ready = queue.Queue()
    threading.Thread(target=lambda: ready.put(process.stdout.readline()), daemon=True).start()
    try:
        line = ready.get(timeout=20)
        if not line:
            raise RuntimeError("QA console failed to start: " + process.stderr.read())
        yield json.loads(line)["url"]
    finally:
        if process.poll() is None:
            process.stdin.write("stop\n")
            process.stdin.flush()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=5)
        for pipe in (process.stdin, process.stdout, process.stderr):
            pipe.close()


def make_config(folder, backend, certificate, key, *, streamed):
    http_port, tls_port = free_port(), free_port()
    template = (ROOT / "reverse_proxy/nginx.conf").read_text(encoding="utf-8")
    template = template.replace("127.0.0.1:8088", backend.removeprefix("http://"))
    template = template.replace("listen 80;", f"listen 127.0.0.1:{http_port};")
    template = template.replace("listen [::]:80;", "")
    template = template.replace("listen 443 ssl http2;", f"listen 127.0.0.1:{tls_port} ssl http2;")
    template = template.replace("listen [::]:443 ssl http2;", "")
    template = template.replace("trac.example.com", "localhost")
    template = template.replace("/etc/ssl/certs/trac.crt", certificate.as_posix())
    template = template.replace("/etc/ssl/private/trac.key", key.as_posix())
    if not streamed:
        # Reproduce the previous template with request buffering at its default.
        template = template.replace("proxy_request_buffering off;", "proxy_request_buffering on;")
    config = folder / "test.conf"
    config.write_text(
        f'pid "{(folder / "nginx.pid").as_posix()}";\n'
        f'error_log "{(folder / "error.log").as_posix()}" warn;\n'
        'events { worker_connections 128; }\nhttp {\naccess_log off;\n'
        f'client_body_temp_path "{(folder / "client-body").as_posix()}";\n'
        f'proxy_temp_path "{(folder / "proxy-temp").as_posix()}";\n'
        + template + '\n}\n',
        encoding="utf-8",
    )
    return config, f"https://127.0.0.1:{tls_port}"


def exercise(nginx, folder, backend, certificate, key, *, streamed):
    folder.mkdir()
    for child in ("logs", "temp", "client-body", "proxy-temp"):
        (folder / child).mkdir()
    config, url = make_config(folder, backend, certificate, key, streamed=streamed)
    command = [nginx, "-p", folder.as_posix() + "/", "-c", str(config)]
    checked = subprocess.run(command + ["-t"], capture_output=True, text=True, creationflags=HIDDEN)
    if checked.returncode:
        raise RuntimeError(checked.stderr)
    process = subprocess.Popen(command + ["-g", "daemon off; master_process off;"], creationflags=HIDDEN)
    try:
        # Certificate is self-signed for this disposable loopback server only.
        with httpx.Client(base_url=url, verify=False, trust_env=False, timeout=30) as client:
            deadline = time.monotonic() + 10
            while True:
                try:
                    client.get("/api/health").raise_for_status()
                    break
                except httpx.HTTPError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Temporary Nginx listener did not become ready")
                    time.sleep(0.05)
            login = client.post("/api/auth/login", json={
                "username": "admin", "password": "temporary-console-browser-password",
            })
            login.raise_for_status()
            sized = client.post("/api/samples/upload", files={"file": ("proxy-benign.bin", io.BytesIO(PAYLOAD))})
            assert sized.status_code == 200, sized.text
            assert sized.json()["document"]["sample"]["size_bytes"] == len(PAYLOAD)
            if streamed:
                boundary = "trac-proxy-chunked"
                body = (
                    f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="chunked.bin"\r\n\r\n'.encode()
                    + PAYLOAD + f"\r\n--{boundary}--\r\n".encode()
                )
                chunks = (body[start:start + 65536] for start in range(0, len(body), 65536))
                chunked = client.post("/api/samples/upload", content=chunks, headers={
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                })
                assert chunked.status_code == 200, chunked.text
                assert chunked.json()["document"]["sample"]["sha256"] == sized.json()["document"]["sample"]["sha256"]
    finally:
        subprocess.run(command + ["-s", "quit"], capture_output=True, creationflags=HIDDEN)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.terminate()
            process.wait(timeout=5)
    warnings = (folder / "error.log").read_text(encoding="utf-8", errors="replace").lower()
    if streamed:
        assert SPOOL_WARNING not in warnings, warnings
        assert not list((folder / "client-body").iterdir())
    else:
        assert SPOOL_WARNING in warnings, "Negative control failed to reproduce Nginx body spooling"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, help="Path to a local nginx executable")
    parser.add_argument("--openssl", default="openssl", help="Path to a local openssl executable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="trac-proxy-qa-") as directory:
        root = Path(directory)
        certificate, key = root / "test.crt", root / "test.key"
        generated = subprocess.run([
            args.openssl, "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
            "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(certificate),
        ], capture_output=True, text=True, creationflags=HIDDEN)
        if generated.returncode:
            raise RuntimeError(generated.stderr)
        with console_server() as backend:
            exercise(args.nginx, root / "negative-control", backend, certificate, key, streamed=False)
            exercise(args.nginx, root / "streamed", backend, certificate, key, streamed=True)
        print(json.dumps({"negative_control_reproduced_spooling": True,
                          "content_length_upload_no_spooling": True, "chunked_upload_no_spooling": True}))


if __name__ == "__main__":
    main()
