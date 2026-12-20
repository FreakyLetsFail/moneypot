"""Only synthetic recipients, isolated stores and intercepted transports."""

import base64
import json
import secrets
import ssl
import time
from unittest.mock import patch
import httpx
import requests
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from hive import alerts
from hive.app import create_app
from hive.db import connection, hasher, initialize


def encoded(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def device():
    raw = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
    )
    return dict(
        endpoint="https://fcm.googleapis.com/fcm/send/test:"
        + secrets.token_urlsafe(24),
        expirationTime=None,
        keys=dict(auth=encoded(secrets.token_bytes(16)), p256dh=encoded(raw)),
    )


@pytest.fixture
def config(monkeypatch, tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    path = tmp_path / "vapid.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    url = tmp_path / "teams"
    url.write_text(
        "https://tenant.environment.api.powerplatform.com/workflows/test?sig="
        + secrets.token_hex()
    )
    for name, value in dict(
        MP_SMTP_HOST="mail.example.org",
        MP_SMTP_FROM="hive@example.org",
        MP_SMTP_TO="team@example.org",
        MP_TEAMS_WEBHOOK_FILE=str(url),
        MP_VAPID_KEY_FILE=str(path),
        MP_VAPID_SUBJECT="mailto:admin@example.org",
    ).items():
        monkeypatch.setenv(name, value)
    initialize()
    return alerts.Channels()


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://fcm.googleapis.com/fcm/send/example",
        "https://localhost:9000/x",
        "https://web.push.apple.com@localhost/somethinglong",
        "https://127.0.0.1/test/test/test",
        "https://fcm.googleapis.com.invalid/fcm/send/123456789",
        "https://fcm.googleapis.com/other/path1234",
        "https://updates.push.services.mozilla.com/wpush/v2/../foo",
        "https://web.push.apple.com/%2f..%2f",
    ],
)
def test_push_destinations(bad_url):
    assert not alerts.valid_endpoint(bad_url)


def test_push_auth_ownership_and_demo(config, monkeypatch):
    # No worker sends traffic during the test.
    monkeypatch.setattr(alerts, "deliver", lambda *_: None)
    sub = device()
    with connection() as db:
        for name in ("admin", "analyst"):
            db.execute(
                "INSERT INTO users VALUES(?,?,?)",
                (name, hasher.hash("isolated-password"), name),
            )
    with TestClient(
        create_app(), base_url="https://testserver", headers={"X-Moneypot": "1"}
    ) as c:

        def login(name):
            c.post(
                "/api/login", json={"name": name, "password": "isolated-password"}
            ).raise_for_status()

        assert c.post("/api/push", json=sub).status_code == 401
        login("admin")
        for bad in [
            {**sub, "endpoint": "https://example.org/invalid"},
            {**sub, "keys": {**sub["keys"], "p256dh": "A" * 87}},
        ]:
            assert c.post("/api/push", json=bad).status_code == 422
        assert c.post("/api/push", json=sub).status_code == 200
        assert c.post("/api/alerts/test", json={}).status_code == 200
        resp = c.get("/api/alerts")
        assert (
            resp.json()["devices"] == 1
            and sub["endpoint"] not in resp.text
            and config.teams not in resp.text
        )
        assert len(resp.json()["items"][0]["deliveries"]) == 3
        login("analyst")
        assert c.post("/api/push", json=sub).status_code == 409
        assert c.request(
            "DELETE", "/api/push", json={"endpoint": sub["endpoint"]}
        ).is_success
        assert c.get("/api/alerts").json()["devices"] == 0
        login("admin")
        assert c.get("/api/alerts").json()["devices"] == 1
        assert c.request("DELETE", "/api/push/all", json={}).is_success
        assert c.get("/api/alerts").json()["devices"] == 0
    assert not any(alerts.Channels(True).enabled.values())


def test_teams_and_email_no_disclosure(config, monkeypatch):
    with connection() as db:
        alerts.record(
            db, config, "login", "internal-secret", time.time(), "10.99.111.5", "ssh"
        )
    requests_sent = []

    def respond(r):
        requests_sent.append(r)
        return httpx.Response(202)

    original = httpx.Client
    monkeypatch.setattr(
        httpx,
        "Client",
        lambda **kw: original(transport=httpx.MockTransport(respond), **kw),
    )
    alerts.deliver(config, "teams")
    card = json.loads(requests_sent[0].content)["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard" and "Anmeldeversuch" in str(card)
    with patch("smtplib.SMTP") as mock:
        smtp = mock.return_value.__enter__.return_value
        alerts.deliver(config, "email")
        smtp.starttls.assert_called_once()
        context = smtp.starttls.call_args.kwargs["context"]
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
        message = smtp.send_message.call_args.args[0]
        assert message["To"] == "team@example.org"
        for private in ("10.99.111.5", "internal-secret", config.teams):
            assert private not in message.get_content() and private not in str(card)
    with connection() as db:
        assert [r[0] for r in db.execute("SELECT status FROM deliveries")] == [
            "sent",
            "sent",
        ]


def test_push_encryption_and_expired_subscription(config, monkeypatch):
    sub = device()
    with connection() as db:
        db.execute("INSERT INTO users VALUES ('test','disabled','analyst')")
        db.execute(
            "INSERT INTO devices(user,endpoint,keys) VALUES ('test',?,?)",
            (sub["endpoint"], json.dumps(sub["keys"])),
        )
        alerts.record(db, config, "alert", "test", time.time())
    sent = []

    def intercept(self, url, **kwargs):
        assert kwargs["allow_redirects"] is False
        assert self.trust_env is False
        sent.append(kwargs)
        response = requests.Response()
        response.status_code = 201 if len(sent) == 1 else 410
        response._content = b""
        return response

    monkeypatch.setattr(requests.Session, "post", intercept)
    alerts.deliver(config, "push")
    assert b"Moneypot" not in sent[0]["data"]
    assert sent[0]["headers"]["content-encoding"] == "aes128gcm"
    with connection() as db:
        assert (
            db.execute("SELECT status FROM deliveries WHERE channel='push'").fetchone()[
                0
            ]
            == "sent"
        )
        alerts.record(db, config, "test", "test", time.time())
    alerts.deliver(config, "push")
    with connection() as db:
        assert db.execute("SELECT count(*) FROM devices").fetchone()[0] == 0


def test_retry_terminal_failure_and_restart(config, monkeypatch, caplog):
    with connection() as db:
        alerts.record(db, config, "test", "hive", time.time())

    def error(*args):
        raise RuntimeError("private-hook")

    monkeypatch.setattr(config, "send", error)
    for attempt in range(6):
        alerts.deliver(config, "teams")
        with connection() as db:
            row = db.execute(
                "SELECT * FROM deliveries WHERE channel='teams'"
            ).fetchone()
            assert row["attempts"] == attempt + 1
            assert row["status"] == ("failed" if attempt == 5 else "pending")
            assert row["due"] > time.time()
            db.execute("UPDATE deliveries SET due=0")
    assert "private-hook" not in caplog.text
    restarted = alerts.Channels()
    with patch.object(restarted, "send") as send:
        alerts.deliver(restarted, "email")
        send.assert_called_once()
        alerts.deliver(restarted, "teams")
        send.assert_called_once()
