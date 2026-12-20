"""Hive policy, ingress boundaries and real passive normalizers on temporary SQLite."""

import json
import time
from datetime import UTC, datetime
from unittest.mock import Mock

import httpx
import pytest
from fastapi.testclient import TestClient

from hive import alerts, demo
from hive.app import create_app
from hive.db import connection, hasher, initialize, prune
from sensor.forwarder import normalize, parse_domains

SETTINGS = "/api/settings"
INGEST = "/api/v1/events"
UI = {"X-Moneypot": "1"}
PASSWORD = "Synthetic-Password-Only"
ZONE = {
    "site": "Berlin",
    "name": "Büro",
    "networks": "10.77.0.0/16",
    "egress": "192.0.2.5/32",
    "proxy": "https://proxy.example.org:8443",
}


@pytest.fixture
def admin():
    # tests/conftest.py isolates MP_DB and removes real transport configuration.
    with TestClient(create_app(), base_url="https://testserver", headers=UI) as client:
        with connection() as db:
            db.execute(
                "INSERT INTO users VALUES('operator',?,'admin')",
                (hasher.hash(PASSWORD),),
            )
        client.post(
            "/api/login", json={"name": "operator", "password": PASSWORD}
        ).raise_for_status()
        yield client


@pytest.fixture
def sensor(admin):
    return (
        admin.post("/api/sensors", json={"name": "branch01"}).raise_for_status().json()
    )


def upload(client, sensor, events, **kwargs):
    return client.post(
        INGEST,
        headers={"Authorization": "Bearer " + sensor["token"]},
        json={"events": events, **kwargs},
    )


def plan(client):
    return client.get(SETTINGS).raise_for_status().json()["plan"]


def test_settings_require_administrator(admin):
    initial = plan(admin)
    account = {"name": "viewer", "password": PASSWORD}
    admin.post("/api/users", json={**account, "role": "analyst"}).raise_for_status()
    admin.post("/api/logout", json={}).raise_for_status()
    assert admin.get(SETTINGS).status_code == 401
    assert admin.put(SETTINGS, json=initial).status_code == 401
    admin.post("/api/login", json=account).raise_for_status()
    assert admin.get(SETTINGS).status_code == 403
    assert admin.put(SETTINGS, json=initial).status_code == 403
    with connection() as db:
        assert db.execute("SELECT COUNT(*) FROM configuration").fetchone()[0] == 0


def test_revision_conflict_normalization_and_audit(admin, sensor):
    first = plan(admin)
    updated = {
        **first,
        "retention": 12,
        "networks": "172.16.0.0/12, 172.16.0.0/12",
        "zones": [
            {
                **ZONE,
                "sensors": [sensor["id"]],
                "domains": "Lure.example.org,lure.example.org",
            }
        ],
    }
    result = admin.put(SETTINGS, json=updated).raise_for_status().json()
    assert result["caddy"] is None
    latest = result["plan"]
    assert latest["revision"] == first["revision"] + 1
    assert latest["networks"] == "172.16.0.0/12"
    assert latest["zones"][0]["domains"] == "lure.example.org"
    assert admin.get("/api/snapshot").json()["sensors"][0]["zone"] == "Berlin · Büro"
    assert admin.put(SETTINGS, json={**first, "retention": 10}).status_code == 409
    assert plan(admin) == latest
    audit = [r for r in admin.get("/api/audit").json() if "retention" in r["target"]]
    assert len(audit) == 1 and audit[0]["actor"] == "operator"
    assert "proxy.example.org" not in audit[0]["target"]


def test_settings_reject_invalid_addresses_untrusted_text_and_duplicate_sensors(
    admin, sensor
):
    first = plan(admin)
    zone = {**ZONE, "sensors": [sensor["id"]]}
    changes = [
        {"dashboard": "https://hive.example.org"},
        {"receiver": "ingest.example.org:443"},
        {"receiver": "ingest.example.org\nrespond 200"},
        {"dashboard": "hive.example.org", "receiver": "HIVE.example.org"},
        {"management": "0.0.0.0/0"},
        {"networks": "10.12.3.4/16"},
        {"scanners": "10.12.0.0/16"},
        *({"receiver_port": port} for port in (True, "8443", 0, 80, 2019, 8421, 65536)),
        {"retention": False},
        {"retention": 0},
        {"retention": 3651},
        {"paused": ["unknown"]},
        {"secret": "private-value"},
        {"zones": [zone, {**zone, "name": "DMZ"}]},
        {"zones": [zone, {**ZONE, "name": "büro "}]},
    ]
    for field, value in [
        ("proxy", "https://user:private-value@proxy.example.org:443"),
        ("proxy", "http://proxy.example.org:0"),
        ("proxy", "https://proxy.example.org:65536"),
        ("proxy", "https://proxy.example.org:443/path"),
        ("proxy", "https://proxy.example.org:443;echo private-value"),
        ("site", "$(echo private-value)"),
        ("name", "Büro\nexport BAD=1"),
        ("domains", "*.example.org"),
        ("domains", "host.example.org;echo private-value"),
        ("egress", "::/0"),
        ("sensors", ["unregistered"]),
    ]:
        changes.append({"zones": [{**ZONE, field: value}]})
    for change in changes:
        response = admin.put(SETTINGS, json={**first, **change})
        assert response.status_code == 422, change
        assert "private-value" not in response.text
    assert plan(admin) == first


def test_receiver_port_is_separate_from_dashboard_and_certificate_names(admin):
    original = plan(admin)
    assert original.pop("receiver_port") == 443
    legacy = admin.put(SETTINGS, json=original).raise_for_status().json()["plan"]
    assert legacy["receiver_port"] == 443
    updated = {
        **legacy,
        "dashboard": "admin.example.org",
        "receiver": "ingest.example.org",
        "receiver_port": 8443,
        "certificates": "existing",
        "management": "10.44.0.0/16",
        "mtls": True,
        "zones": [ZONE],
    }
    exported = admin.put(SETTINGS, json=updated).raise_for_status().json()["caddy"]
    assert plan(admin)["receiver_port"] == 8443
    assert exported.startswith("https://ingest.example.org:8443 {")
    assert "/etc/caddy/tls/ingest.example.org.crt" in exported
    assert "mode require_and_verify" in exported
    assert "\nadmin.example.org {" in exported
    assert exported.count(":8443") == 1


def test_demo_caddy_is_role_separated_and_requires_explicit_access_lists():
    initialize()
    demo.seed()
    with TestClient(
        create_app(demo=True), base_url="https://testserver", headers=UI
    ) as client:
        client.post("/api/preview", json={}).raise_for_status()
        data = client.get(SETTINGS).raise_for_status().json()
        config = data["plan"]
        receiver, dashboard = data["caddy"].split(config["dashboard"] + " {")
        assert receiver.startswith(config["receiver"] + " {")
        for zone in config["zones"]:
            assert zone["egress"] in receiver
        assert "method POST" in receiver and "path /api/v1/events" in receiver
        assert "mode require_and_verify" in receiver
        assert "pem_file /etc/caddy/tls/sensor-ca.pem" in receiver
        assert "respond 404" in receiver
        assert "client_auth" not in dashboard
        assert "remote_ip " + config["management"] in dashboard
        assert "not path /api/v1/events*" in dashboard
        assert "header_up X-Moneypot-Dashboard 1" in dashboard
        assert "respond 403" in dashboard
        assert (
            client.post(
                INGEST,
                headers={"Authorization": "Bearer synthetic"},
                json={"events": []},
            ).status_code
            == 403
        )
        config["management"] = ""
        saved = client.put(SETTINGS, json=config).raise_for_status().json()
        assert saved["caddy"] is None
        updated = {**saved["plan"], "management": "10.77.0.0/16"}
        updated["zones"][0]["egress"] = ""
        assert (
            client.put(SETTINGS, json=updated).raise_for_status().json()["caddy"]
            is None
        )


def test_dashboard_marker_blocks_sensor_even_with_valid_token(admin, sensor):
    admin.headers["X-Moneypot-Dashboard"] = "1"
    assert upload(admin, sensor, []).status_code == 403
    with connection() as db:
        assert db.execute("SELECT last_seen FROM sensors").fetchone()[0] is None
    del admin.headers["X-Moneypot-Dashboard"]
    assert upload(admin, sensor, []).json() == {"accepted": 0}


def test_pausing_blocks_ai_and_delivery_without_losing_pending_work(admin, monkeypatch):
    # The test client uses its own in-process transport. Block all external HTTP.
    monkeypatch.setattr(
        httpx.HTTPTransport,
        "handle_request",
        lambda *_: pytest.fail("No network calls allowed"),
    )
    monkeypatch.setenv("MP_AI_URL", "https://model.invalid/chat")
    monkeypatch.setenv("MP_AI_MODEL", "test-model")
    assert admin.get("/api/session").json()["ai"]
    channels = alerts.Channels()
    channels.mail = "test.invalid"
    channels.teams = "synthetic-webhook"
    channels.public_key = "synthetic-key"
    channels.send = Mock()
    with connection() as db:
        db.execute(
            "INSERT INTO devices(user,endpoint,keys) VALUES('operator','synthetic-device','{}')"
        )
        alerts.record(db, channels, "test", "Hive", time.time() - 1)
    first = plan(admin)
    next_plan = (
        admin.put(SETTINGS, json={**first, "paused": ["email", "ai", "teams", "push"]})
        .raise_for_status()
        .json()["plan"]
    )
    assert not admin.get("/api/session").json()["ai"]
    assert admin.post("/api/analysis", json={}).status_code == 503
    with connection() as db:
        assert not any(channels.active(db).values())
        alerts.record(db, channels, "test", "Hive", time.time())
    for channel in channels.enabled:
        alerts.deliver(channels, channel)
    channels.send.assert_not_called()
    with connection() as db:
        assert [row[0] for row in db.execute("SELECT status FROM deliveries")] == [
            "pending"
        ] * 3
        assert db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 2
    admin.put(SETTINGS, json={**next_plan, "paused": []}).raise_for_status()
    for channel in channels.enabled:
        alerts.deliver(channels, channel)
    assert channels.send.call_count == 3
    assert {call.args[0] for call in channels.send.call_args_list} == {
        "teams",
        "email",
        "push",
    }
    assert admin.get("/api/session").json()["ai"]


def test_retention_uses_saved_days_and_receipt_time(admin, sensor):
    old = time.time() - 3 * 86400
    with connection() as db:
        for i, receipt in enumerate((old, time.time())):
            db.execute(
                "INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    sensor["id"],
                    str(i),
                    old,
                    "10.77.1.1",
                    2222,
                    "ssh",
                    "cowrie",
                    "login",
                    None,
                    receipt,
                ),
            )
            db.execute(
                "INSERT INTO audit VALUES(?,?,?,?)", (receipt, "sample", "test", str(i))
            )
            db.execute(
                "INSERT INTO alerts(stamp,kind,sensor) VALUES(?,?,?)",
                (receipt, "test", "Hive"),
            )
    prune()
    with connection() as db:
        assert db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2
    admin.put(SETTINGS, json={**plan(admin), "retention": 2}).raise_for_status()
    prune()
    with connection() as db:
        assert [r[0] for r in db.execute("SELECT id FROM events")] == ["1"]
        assert [
            r[0] for r in db.execute("SELECT target FROM audit WHERE actor='sample'")
        ] == ["1"]
        assert db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1


def test_ingest_passive_sources_and_reject_invalid_combinations(admin, sensor):
    stamp = datetime.now(UTC).isoformat()
    raw = [
        (
            "windows",
            {
                "TimeCreated": stamp,
                "EventID": 4625,
                "IpAddress": "::ffff:10.77.1.1",
                "TargetUserName": "private-value",
            },
        ),
        ("zeek", {"ts": stamp, "id.orig_h": "10.77.1.2", "query": "lure.example.org"}),
        (
            "suricata",
            {
                "timestamp": stamp,
                "src_ip": "10.77.1.3",
                "event_type": "alert",
                "alert": {"signature": "private-value"},
            },
        ),
    ]
    events = [
        normalize(name, json.dumps(record).encode(), parse_domains("lure.example.org"))
        for name, record in raw
    ]
    windows, zeek, ids = events
    for bad in [
        {**windows, "service": "ids"},
        {**windows, "kind": "login"},
        {**ids, "port": -1},
        {**ids, "service": "ad-login"},
        {**zeek, "port": 0},
        {**zeek, "port": 65536},
        {**windows, "honeypot": "cowrie", "service": "ssh"},
        {**ids, "honeypot": "opencanary", "service": "mysql"},
    ]:
        assert upload(admin, sensor, [ids, bad]).status_code == 422
    assert upload(admin, sensor, [], unavailable=["unknown"]).status_code == 422
    assert admin.get("/api/snapshot").json()["total"] == 0
    assert upload(
        admin,
        sensor,
        events,
        unavailable=["cowrie", "opencanary", "windows", "suricata", "zeek"],
    ).json() == {"accepted": 3}
    response = admin.get("/api/snapshot")
    assert (
        "private-value" not in response.text and "lure.example.org" not in response.text
    )
    assert {
        (e["honeypot"], e["service"], e["port"]) for e in response.json()["events"]
    } == {
        ("windows", "ad-login", 0),
        ("zeek", "dns-canary", 53),
        ("suricata", "ids", 0),
    }
    assert upload(admin, sensor, events).json() == {"accepted": 3}
    assert admin.get("/api/snapshot").json()["total"] == 3
    with connection() as db:
        assert [r[0] for r in db.execute("SELECT kind FROM alerts ORDER BY id")] == [
            "alert",
            "alert",
            "alert",
            "logs",
            "recovered",
        ]


def test_zone_networks_and_scanners_apply_to_new_contacts(admin, sensor):
    updated = {
        **plan(admin),
        "networks": "172.16.0.0/12",
        "scanners": "10.77.1.8",
        "zones": [{**ZONE, "sensors": [sensor["id"]]}],
    }
    admin.put(SETTINGS, json=updated).raise_for_status()
    stamp = datetime.now(UTC).isoformat()
    raw = [
        ("10.77.1.5", "cowrie.session.connect"),
        ("10.77.1.8", "cowrie.session.connect"),
        ("10.77.1.8", "cowrie.login.failed"),
        ("10.100.1.2", "cowrie.session.connect"),
    ]
    events = [
        normalize(
            "cowrie",
            json.dumps({"timestamp": stamp, "src_ip": ip, "eventid": code}).encode(),
        )
        for ip, code in raw
    ]
    assert upload(admin, sensor, events).json() == {"accepted": 4}
    items = admin.get("/api/alerts").raise_for_status().json()["items"]
    assert {(item["source_ip"], item["kind"]) for item in items} == {
        ("10.77.1.5", "contact"),
        ("10.77.1.8", "login"),
    }
