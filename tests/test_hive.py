"""Hive API tests with a temporary database and real Sensor metadata."""

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from hive.app import create_app, digest
from hive.db import connection, hasher, prune
from sensor.forwarder import normalize

ROOT = {"name": "operator", "password": "Synthetic-test-password"}
UI = {"X-Moneypot": "1"}
INGEST = "/api/v1/events"

# Synthetic log data only. No requests to the recorded addresses.
INTERNAL_IP = "10.4.8.12"


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("MP_DB", str(tmp_path / "test.sqlite"))
    for name in (
        "MP_AI_URL",
        "MP_AI_MODEL",
        "MP_AI_KEY_FILE",
        "MP_SCANNERS",
        "MP_INTERNAL_CIDRS",
    ):
        monkeypatch.delenv(name, raising=False)

    with TestClient(create_app(), base_url="https://testserver") as c:
        with connection() as db:
            db.execute(
                "INSERT INTO users VALUES(?,?,?)",
                (ROOT["name"], hasher.hash(ROOT["password"]), "admin"),
            )
        yield c


@pytest.fixture
def admin(client):
    client.headers.update(UI)
    result = client.post("/api/login", json=ROOT)
    assert result.status_code == 200
    return client


@pytest.fixture
def sensor(admin):
    response = admin.post("/api/sensors", json={"name": "internal-zone"})
    assert response.status_code == 200
    return response.json()


@pytest.fixture
def events():
    timestamp = datetime.now(UTC).isoformat()
    raw = [
        (
            "cowrie",
            {
                "eventid": "cowrie.login.failed",
                "src_ip": INTERNAL_IP,
                "password": "private-value",
                "timestamp": timestamp,
            },
        ),
        (
            "opencanary",
            {
                "logtype": 17001,
                "src_host": "2001:db8::17",
                "dst_port": 6379,
                "logdata": {"command": "private-value"},
                "utc_time": timestamp,
            },
        ),
    ]
    return [normalize(name, json.dumps(record).encode()) for name, record in raw]


def test_session_security(client):
    assert client.get("/api/snapshot").status_code == 401
    assert client.post("/api/login", json=ROOT).status_code == 403
    client.headers.update(UI)
    assert (
        client.post("/api/login", json={**ROOT, "name": "unknown"}).status_code == 401
    )
    result = client.post("/api/login", json=ROOT)
    assert result.status_code == 200
    cookie = result.headers["set-cookie"].lower()
    assert all(
        flag in cookie
        for flag in ("__host-mp=", "httponly", "samesite=strict", "secure", "path=/")
    )
    assert result.headers["cache-control"] == "no-store"
    assert client.get("/api/session").json()["user"]["role"] == "admin"
    with connection() as db:
        assert db.execute("SELECT digest FROM sessions").fetchone()[0] == digest(
            client.cookies["__Host-mp"]
        )
    assert client.post("/api/logout", json={}).status_code == 200
    assert client.get("/api/snapshot").status_code == 401
    with connection() as db:
        assert db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0


def test_analyst_readonly_and_session_expiry(admin):
    account = {**ROOT, "name": "reader"}
    assert (
        admin.post("/api/users", json={**account, "role": "analyst"}).status_code == 200
    )
    assert admin.request("DELETE", "/api/users/operator", json={}).status_code == 409
    assert admin.post("/api/logout", json={}).status_code == 200
    assert admin.post("/api/login", json=account).status_code == 200
    assert admin.get("/api/snapshot").status_code == 200
    for url in ("/api/audit", "/api/users"):
        assert admin.get(url).status_code == 403
    for url in ("/api/alerts/test", "/api/users", "/api/sensors"):
        assert admin.post(url, json={}).status_code == 403
    with connection() as db:
        db.execute("UPDATE sessions SET expires=0")
    assert admin.get("/api/snapshot").status_code == 401


def test_sensor_replay_heartbeat_revocation(admin, sensor, events):
    headers = bearer(sensor["token"])
    assert admin.post(INGEST, json={"events": []}).status_code == 401
    admin.headers.pop("x-moneypot")
    assert admin.post(INGEST, headers=headers, json={"events": []}).json() == {
        "accepted": 0
    }
    assert admin.get("/api/snapshot").json()["sensors"][0]["online"]
    for _ in range(2):
        assert admin.post(INGEST, headers=headers, json={"events": events}).json() == {
            "accepted": 2
        }
    response = admin.get("/api/snapshot", params={"sensor": sensor["id"]})
    data = response.json()
    assert (data["total"], data["high"], data["sources"]) == (2, 1, 2)
    assert sensor["token"] not in response.text and "private-value" not in response.text
    assert admin.get("/api/snapshot", params={"sensor": "absent"}).json()["total"] == 0
    admin.headers.update(UI)
    assert (
        admin.request("DELETE", "/api/sensors/" + sensor["id"], json={}).status_code
        == 200
    )
    assert (
        admin.post(INGEST, headers=headers, json={"events": events}).status_code == 401
    )
    assert not admin.get("/api/snapshot").json()["sensors"][0]["online"]
    assert sensor["token"] not in admin.get("/api/audit").text


def test_invalid_batches_are_atomic(admin, sensor, events):
    headers = bearer(sensor["token"])
    for patch in (
        {"source_ip": "not-an-address"},
        {"kind": "unknown"},
        {"port": 70000},
        {"timestamp": "1999-01-01T00:00:00Z"},
        {"timestamp": (datetime.now(UTC) + timedelta(days=1)).isoformat()},
        {"timestamp": "2025-01-01T12:00:00"},
        {"password": "private-value"},
    ):
        result = admin.post(
            INGEST,
            headers=headers,
            json={"events": [events[0], {**events[1], **patch}]},
        )
        assert result.status_code == 422
        assert "private-value" not in result.text
    assert (
        admin.post(
            INGEST, headers=headers, json={"events": [events[0]] * 201}
        ).status_code
        == 422
    )
    assert admin.post(INGEST, headers=headers, content=b" " * 131073).status_code == 413
    assert admin.get("/api/snapshot").json()["total"] == 0


def test_observation_only(admin, sensor, events):
    for url in ("/api/blocks", "/api/feed", "/api/v1/blocklist.txt"):
        assert admin.get(url).status_code == 404
        assert admin.post(url, json={}).status_code in (404, 405)
    assert (
        admin.post(
            INGEST, headers=bearer(sensor["token"]), json={"events": events}
        ).status_code
        == 200
    )
    assert len(admin.get("/api/alerts").json()["items"]) == 1
    with connection() as db:
        assert not db.execute(
            "SELECT name FROM sqlite_master WHERE name IN ('blocks','settings')"
        ).fetchall()
        db.execute("UPDATE events SET received=0")
        db.execute("UPDATE alerts SET stamp=0")
    prune()
    assert not admin.get("/api/alerts").json()["items"]
    assert admin.get("/api/snapshot").json()["total"] == 0


def test_ai_opt_in_and_minimization(admin, sensor, events, monkeypatch):
    events[1]["service"] = "untrusted_label"
    assert (
        admin.post(
            INGEST, headers=bearer(sensor["token"]), json={"events": events}
        ).status_code
        == 200
    )
    assert admin.post("/api/analysis", json={}).status_code == 503
    monkeypatch.setenv("MP_AI_URL", "https://model.invalid/chat")
    monkeypatch.setenv("MP_AI_MODEL", "local-model")
    outbound = []

    def respond(request):
        outbound.append(request)
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "Kurzbericht"}}]}
        )

    original = httpx.Client
    monkeypatch.setattr(
        httpx,
        "Client",
        lambda **kw: original(transport=httpx.MockTransport(respond), **kw),
    )
    assert admin.post("/api/analysis", json={"sensor": sensor["id"]}).json() == {
        "text": "Kurzbericht"
    }
    assert len(outbound) == 1
    body = outbound[0].content.decode()
    assert "ssh" in body and "counts" in body
    for private in (
        INTERNAL_IP,
        "2001:db8::17",
        "internal-zone",
        sensor["id"],
        sensor["token"],
        "untrusted_label",
        "private-value",
        ROOT["name"],
    ):
        assert private not in body


def test_internal_window_and_evidence(admin, sensor, events):
    from uuid import uuid4

    second = admin.post("/api/sensors", json={"name": "office"}).json()

    now = datetime.now(UTC)

    def send(s, age, service="ssh", source=INTERNAL_IP):
        event = {
            **events[0],
            "source_ip": source,
            "id": str(uuid4()),
            "kind": "connection",
            "service": service,
            "timestamp": (now - timedelta(seconds=age)).isoformat(),
        }
        assert (
            admin.post(
                INGEST, headers=bearer(s["token"]), json={"events": [event]}
            ).status_code
            == 200
        )

    send(sensor, 800)
    send(second, 100)
    send(sensor, 90, source="192.0.2.5")
    assert (
        admin.get("/api/snapshot").json()["findings"]["items"][0]["reason"] == "contact"
    )
    send(sensor, 130, "telnet")
    findings = admin.get("/api/snapshot").json()["findings"]
    assert findings["count"] == findings["urgent"] == 1
    finding = findings["items"][0]
    assert finding["reason"] == "spread" and finding["sensors"] == [
        "internal-zone",
        "office",
    ]
    assert (
        len(
            admin.get(
                "/api/evidence", params={k: finding[k] for k in ("ip", "start", "end")}
            ).json()
        )
        == 2
    )
    assert (
        admin.get("/api/snapshot", params={"sensor": sensor["id"]}).json()["findings"][
            "urgent"
        ]
        == 0
    )
    assert len(admin.get("/api/alerts").json()["items"]) == 3


def test_scanner_exception_and_rolling_window(monkeypatch):
    from hive.internal import Policy, summarize
    from hive.db import iso

    monkeypatch.setenv("MP_SCANNERS", "10.20.30.1")
    monkeypatch.setenv("MP_INTERNAL_CIDRS", "10.20.30.0/24,fd11::/64")

    policy = Policy()
    from ipaddress import ip_address

    assert policy.internal(ip_address("fd11::1"))
    assert not policy.internal(ip_address("192.168.10.1"))

    def check(ip, kinds):
        rows = [
            dict(
                source_ip=ip, stamp=595 + i * 45, sensor="one", service=f"s{i}", kind=k
            )
            for i, k in enumerate(kinds)
        ]
        return summarize(rows, policy, iso)["items"]

    assert not check("10.20.30.1", ["connection"] * 3)
    assert check("10.20.30.1", ["command"])[0]["reason"] == "command"
    assert check("10.20.30.1", ["login"] * 3)[0]["reason"] == "repeated"
    assert check("10.20.30.2", ["connection"] * 3)[0]["reason"] == "services"


def test_heartbeat_logs_loss_and_recovery(admin, sensor):
    from hive.alerts import check_sensors, Channels

    def send(missing):
        res = admin.post(
            INGEST,
            headers=bearer(sensor["token"]),
            json={"events": [], "unavailable": missing},
        )
        assert res.status_code == 200

    def states():
        return [r["kind"] for r in admin.get("/api/alerts").json()["items"]]

    send(["cowrie"])
    send(["cowrie"])
    assert states() == ["logs"]
    send([])
    with connection() as db:
        db.execute("UPDATE sensors SET last_seen=last_seen-130")
    for _ in range(2):
        check_sensors(Channels())
    assert states() == ["offline", "recovered", "logs"]
    send([])
    assert states() == ["recovered", "offline", "recovered", "logs"]


def test_coalescing_and_replay(admin, sensor, events):
    from uuid import uuid4

    login = events[0]
    payload = {
        "events": [
            login,
            login,
            {**login, "id": str(uuid4())},
            {**login, "id": str(uuid4()), "kind": "command"},
        ]
    }
    for _ in range(2):
        assert admin.post(
            INGEST, headers=bearer(sensor["token"]), json=payload
        ).json() == {"accepted": 4}
    items = admin.get("/api/alerts").json()["items"]
    assert [(a["kind"], a["count"]) for a in items] == [("command", 1), ("login", 2)]
    assert admin.post("/api/alerts/test", json={}).status_code == 409


def test_cross_origin_and_rate_limit(client):
    assert (
        client.post(
            "/api/login", headers={**UI, "sec-fetch-site": "cross-site"}, json=ROOT
        ).status_code
        == 403
    )
    client.headers.update(UI)
    for _ in range(12):
        assert client.post("/api/login", json=ROOT).is_success
    assert client.post("/api/login", json=ROOT).status_code == 429
    assert (
        "frame-ancestors"
        in client.get("/api/session").headers["content-security-policy"]
    )
    with connection() as db:
        assert db.execute("SELECT count(*) FROM sessions").fetchone()[0] == 1


def test_deleted_account_loses_access(admin, client):
    account = {**ROOT, "name": "reader"}
    admin.post("/api/users", json={**account, "role": "analyst"}).raise_for_status()
    admin_token = admin.cookies["__Host-mp"]
    client.cookies.clear()
    client.post("/api/login", json=account).raise_for_status()
    reader = client.cookies["__Host-mp"]
    for path in ("/api/users/operator", "/api/sensors/fake"):
        assert client.request("DELETE", path, json={}).status_code == 403
    client.cookies.clear()
    client.cookies.set("__Host-mp", admin_token)
    assert client.request("DELETE", "/api/users/reader", json={}).status_code == 200
    client.cookies.set("__Host-mp", reader)
    assert client.get("/api/alerts").status_code == 401


def test_password_rotation_and_device_revocation(admin):
    old = admin.cookies["__Host-mp"]
    with connection() as db:
        db.execute(
            "INSERT INTO devices(user,endpoint,keys) VALUES('operator','dummy','{}')"
        )
        db.execute("INSERT INTO sessions VALUES('old','operator',9999999999)")
    body = {
        "current_password": "not-the-password",
        "new_password": "new-test-password-only",
    }
    assert admin.post("/api/password", json=body).status_code == 400
    body["current_password"] = ROOT["password"]
    assert admin.post("/api/password", json=body).is_success
    assert old != admin.cookies["__Host-mp"]
    assert admin.get("/api/users").status_code == 200
    with connection() as db:
        assert db.execute("SELECT count(*) FROM sessions").fetchone()[0] == 1
        assert not db.execute("SELECT 1 FROM devices").fetchone()
    assert admin.post("/api/login", json=ROOT).status_code == 401
    assert (
        admin.post(
            "/api/login", json={**ROOT, "password": body["new_password"]}
        ).status_code
        == 200
    )


def test_alarm_storage_failure_rolls_back_receipt(admin, sensor, events):
    # Simulate unavailable alarm storage after event insertion, before acknowledgement.
    with connection() as db:
        db.execute("""CREATE TRIGGER unavailable BEFORE INSERT ON alerts
                      BEGIN SELECT RAISE(ABORT, 'storage unavailable'); END;""")
    batch = {"events": events}
    headers = bearer(sensor["token"])
    assert not admin.post(INGEST, headers=headers, json=batch).is_success
    with connection() as db:
        assert db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
        assert db.execute("SELECT last_seen FROM sensors").fetchone()[0] is None
        db.execute("DROP TRIGGER unavailable")
    admin.post(INGEST, headers=headers, json=batch).raise_for_status()
    assert len(admin.get("/api/alerts").json()["items"]) == 1
    result = admin.get("/api/snapshot", params={"sensor": "unknown"}).json()
    assert result["total"] == result["sources"] == 0
    assert result["services"] == result["events"] == result["findings"]["items"] == []


def test_evidence_keeps_window_edges_at_submillisecond_precision(admin, sensor):
    from math import nextafter
    from time import time
    from uuid import uuid4

    base = int(time()) - 90
    stamps = [nextafter(float(base), 0.0), base + 1.002123, base + 2.003456]
    with connection() as db:
        for stamp in stamps:
            db.execute(
                "INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    sensor["id"],
                    str(uuid4()),
                    stamp,
                    INTERNAL_IP,
                    2222,
                    "ssh",
                    "cowrie",
                    "login",
                    None,
                    stamp,
                ),
            )
    finding = admin.get("/api/snapshot").json()["findings"]["items"][0]
    params = {k: finding[k] for k in ("ip", "start", "end")}
    matches = admin.get("/api/evidence", params=params).raise_for_status().json()
    assert len(matches) == finding["count"] == 3
