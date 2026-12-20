"""Loopback-only test of sensor → TLS Hive → durable alarm → SMTP over TLS."""

import os
import secrets
import socket
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from email import message_from_bytes

import httpx

from hive.db import connection, hasher, initialize
from sensor.forwarder import Hive, normalize


def receiver(listener, cert, key):
    listener.settimeout(20)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    with (
        listener.accept()[0] as raw,
        context.wrap_socket(raw, server_side=True) as conn,
    ):
        conn.settimeout(8)
        incoming = conn.makefile("rb")
        conn.sendall(b"220 loopback ESMTP\r\n")
        data = []
        while line := incoming.readline():
            if line.lower().startswith(b"quit"):
                conn.sendall(b"221 bye\r\n")
                break
            if line.lower().startswith(b"data"):
                conn.sendall(b"354 Message follows\r\n")
                while chunk := incoming.readline():
                    if chunk == b".\r\n":
                        break
                    data.append(chunk)
            conn.sendall(b"250 OK\r\n")
        return message_from_bytes(b"".join(data))


def test_sensor_to_email(tmp_path):
    cert = tmp_path / "ca.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        stderr=subprocess.DEVNULL,
        check=True,
    )
    initialize()
    pwd = secrets.token_urlsafe(24)
    with connection() as db:
        db.execute("INSERT INTO users VALUES('admin',?,'admin')", (hasher.hash(pwd),))
    with socket.socket() as smtp, socket.socket() as web, ThreadPoolExecutor(1) as pool:
        smtp.bind(("127.0.0.1", 0))
        smtp.listen()
        web.bind(("127.0.0.1", 0))
        port = web.getsockname()[1]
        web.close()
        env = dict(
            os.environ,
            SSL_CERT_FILE=str(cert),
            MP_SMTP_HOST="127.0.0.1",
            MP_SMTP_PORT=str(smtp.getsockname()[1]),
            MP_SMTP_FROM="test@example.invalid",
            MP_SMTP_TO="test@example.invalid",
            MP_SMTP_MODE="tls",
        )
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "--factory",
                "hive.app:create_app",
                "--port",
                str(port),
                "--host",
                "127.0.0.1",
                "--ssl-keyfile",
                str(key),
                "--ssl-certfile",
                str(cert),
                "--no-access-log",
            ],
            env=env,
        )
        try:
            origin = f"https://127.0.0.1:{port}"
            with httpx.Client(
                base_url=origin,
                headers={"X-Moneypot": "1"},
                verify=ssl.create_default_context(cafile=str(cert)),
                trust_env=False,
            ) as c:
                for _ in range(150):
                    try:
                        c.get("/healthz").raise_for_status()
                        break
                    except httpx.ConnectError:
                        assert proc.poll() is None
                        time.sleep(0.1)
                c.post(
                    "/api/login", json={"name": "admin", "password": pwd}
                ).raise_for_status()
                token = (
                    c.post("/api/sensors", json={"name": "office"})
                    .raise_for_status()
                    .json()["token"]
                )
                hive = Hive(origin, token, ca_file=str(cert))
                evt = normalize(
                    "cowrie",
                    b'{"eventid":"cowrie.session.connect","src_ip":"10.12.1.8","timestamp":"2025-01-03T00:00:00Z"}',
                )
                future = pool.submit(receiver, smtp, cert, key)
                try:
                    assert hive.post([evt]) is None
                    assert hive.post([evt]) is None
                finally:
                    hive.http.clear()
                msg = future.result(timeout=18)
                assert b"#1" in msg.get_payload(decode=True)
                assert b"10.12.1.8" not in msg.get_payload(decode=True)
                for _ in range(30):
                    rows = c.get("/api/alerts").raise_for_status().json()["items"]
                    if rows[0]["deliveries"][0]["status"] == "sent":
                        break
                    time.sleep(0.1)
                assert len(rows) == 1 and rows[0]["count"] == 1
                assert rows[0]["deliveries"] == [{"channel": "email", "status": "sent"}]
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
