"""Transactional alert outbox. Only the single Hive worker performs delivery."""

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import smtplib
import ssl
import time
from email.message import EmailMessage
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pywebpush import WebPushException, webpush

from . import configuration
from .db import connection, iso
from .internal import STRONG

LOG = logging.getLogger("moneypot.alerts")
LABELS = {
    "contact": "Köderkontakt",
    "login": "Anmeldeversuch",
    "command": "Befehl am Köder",
    "download": "Download",
    "alert": "Sensorwarnung",
    "logs": "Logquelle ausgefallen",
    "offline": "Sensor offline",
    "recovered": "Sensor wieder bereit",
    "test": "Testalarm",
}
PUSH_HOSTS = {
    "fcm.googleapis.com": ("/fcm/send/", "/wp/"),
    "updates.push.services.mozilla.com": ("/wpush/v2/", "/push/v1/"),
    "web.push.apple.com": ("/",),
}


def valid_endpoint(url):
    if not re.fullmatch(r"https://[a-z0-9.-]+/[A-Za-z0-9_./~=:-]{12,3072}", url):
        return False
    parsed = urlsplit(url)
    return (
        parsed.path.startswith(PUSH_HOSTS.get(parsed.netloc, ()))
        and ".." not in parsed.path
    )


def validate_keys(keys):
    def decode(text):
        return base64.b64decode(
            text + "=" * (-len(text) % 4), altchars=b"-_", validate=True
        )

    point = decode(keys["p256dh"])
    if len(point) != 65 or len(decode(keys["auth"])) != 16:
        raise ValueError()
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)


def secret(name):
    source = os.getenv(name)
    if not source:
        return ""
    value = Path(source).read_text().strip()
    if not value or "\n" in value or "\r" in value:
        raise ValueError(f"{name} muss genau eine Zeile enthalten.")
    return value


class Channels:
    def __init__(self, demo=False):
        self.teams = self.mail = self.subject = self.public_key = None
        if demo:
            return
        self.teams = secret("MP_TEAMS_WEBHOOK_FILE")
        if self.teams:
            u = urlsplit(self.teams)
            if (
                u.scheme != "https"
                or u.netloc != u.hostname
                or not u.hostname
                or not u.hostname.endswith(
                    (".logic.azure.com", ".api.powerplatform.com")
                )
                or not re.fullmatch("[a-z0-9.-]+", u.hostname)
                or u.fragment
            ):
                raise ValueError("Ungültige Microsoft Teams Workflows URL.")
        self.mail = os.getenv("MP_SMTP_HOST")
        if self.mail:
            self.sender = os.environ["MP_SMTP_FROM"]
            self.recipient = os.environ["MP_SMTP_TO"]
            for addr in [self.sender, self.recipient]:
                if not re.fullmatch(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9.-]+", addr):
                    raise ValueError(
                        "Eine einzelne E-Mail-Adresse pro Feld erforderlich."
                    )
            self.mode = os.getenv("MP_SMTP_MODE", "starttls")
            self.port = int(
                os.getenv("MP_SMTP_PORT") or (465 if self.mode == "tls" else 587)
            )
            self.username = os.getenv("MP_SMTP_USER")
            self.password = secret("MP_SMTP_PASSWORD_FILE")
            if self.mode not in ("tls", "starttls") or bool(self.username) != bool(
                self.password
            ):
                raise ValueError("SMTP TLS oder Anmeldedaten ungültig.")
        self.subject = os.getenv("MP_VAPID_SUBJECT")
        if self.subject:
            if not re.fullmatch("mailto:[^@\\s]+@[^@\\s]+", self.subject):
                raise ValueError("VAPID benötigt eine mailto:-Kontaktadresse.")
            self.pem = Path(os.environ["MP_VAPID_KEY_FILE"])
            signer = serialization.load_pem_private_key(
                self.pem.read_bytes(), password=None
            )
            if not isinstance(signer, ec.EllipticCurvePrivateKey) or not isinstance(
                signer.curve, ec.SECP256R1
            ):
                raise ValueError("VAPID benötigt einen P-256-Schlüssel.")
            raw = signer.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint,
            )
            self.public_key = base64.urlsafe_b64encode(raw).decode().rstrip("=")

    @property
    def enabled(self):
        return dict(
            teams=bool(self.teams), email=bool(self.mail), push=bool(self.public_key)
        )

    def active(self, db):
        if not any(self.enabled.values()):
            return self.enabled
        paused = configuration.load(db).paused
        return {key: value and key not in paused for key, value in self.enabled.items()}

    def targets(self, db):
        for name, enabled in self.active(db).items():
            if not enabled:
                continue
            if name == "push":
                for row in db.execute("SELECT id FROM devices"):
                    yield name, row[0]
            else:
                yield name, 0

    def send(self, channel, device, payload):
        if not self.enabled[channel]:
            raise ValueError("Kanal deaktiviert")
        text = payload["body"]
        if channel == "teams":
            card = {
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": [
                    {"type": "TextBlock", "weight": "Bolder", "text": payload["title"]},
                    {"type": "TextBlock", "text": text, "wrap": True},
                ],
            }
            with httpx.Client(
                timeout=8, trust_env=False, follow_redirects=False
            ) as client:
                with client.stream(
                    "POST",
                    self.teams,
                    json={
                        "type": "message",
                        "attachments": [
                            {
                                "contentType": "application/vnd.microsoft.card.adaptive",
                                "content": card,
                            }
                        ],
                    },
                ) as response:
                    response.raise_for_status()
        elif channel == "email":
            msg = EmailMessage()
            msg["From"], msg["To"], msg["Subject"] = (
                self.sender,
                self.recipient,
                payload["title"],
            )
            msg.set_content(text)
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            with (
                smtplib.SMTP_SSL(self.mail, self.port, timeout=8, context=context)
                if self.mode == "tls"
                else smtplib.SMTP(self.mail, self.port, timeout=8)
            ) as smtp:
                if self.mode == "starttls":
                    smtp.starttls(context=context)
                if self.username:
                    smtp.login(self.username, self.password)
                smtp.send_message(msg)
        else:
            if not device or not valid_endpoint(device["endpoint"]):
                raise ValueError("Ungültige Push-Adresse")
            with PushSession() as session:
                session.trust_env = False
                webpush(
                    subscription_info={
                        "endpoint": device["endpoint"],
                        "keys": json.loads(device["keys"]),
                    },
                    data=json.dumps(payload),
                    vapid_private_key=str(self.pem),
                    vapid_claims={"sub": self.subject},
                    timeout=8,
                    ttl=600,
                    requests_session=session,
                )


class PushSession(requests.Session):
    def post(self, url, **kwargs):
        if not valid_endpoint(url):
            raise ValueError()
        kwargs["allow_redirects"] = False
        return super().post(url, **kwargs)


def record(db, channels, kind, sensor, now, source=None, service=None):
    if (
        source
        and db.execute(
            """UPDATE alerts SET count=count+1 WHERE id=(
        SELECT id FROM alerts WHERE sensor=? AND source_ip=? AND kind=? AND service=? AND stamp>?
        ORDER BY id DESC LIMIT 1)""",
            (sensor, source, kind, service, now - 60),
        ).rowcount
    ):
        return
    alert_id = db.execute(
        "INSERT INTO alerts(stamp,kind,sensor,source_ip,service) VALUES(?,?,?,?,?)",
        (now, kind, sensor, source, service),
    ).lastrowid
    db.executemany(
        "INSERT INTO deliveries(alert,channel,device,due) VALUES(?,?,?,?)",
        [(alert_id, name, target, now) for name, target in channels.targets(db)],
    )


def contact(db, channels, policy, name, ip, service, kind, now):
    addr = ip_address(ip)
    if not policy.internal(addr) or (
        addr in policy.scanners and kind not in STRONG | {"login"}
    ):
        return
    record(
        db,
        channels,
        kind if kind in STRONG | {"login"} else "contact",
        name,
        now,
        ip,
        service,
    )


def health(db, channels, sid, name, state, now):
    prev = db.execute("SELECT state FROM health WHERE sensor=?", (sid,)).fetchone()
    if state == (prev[0] if prev else ""):
        return
    db.execute("INSERT OR REPLACE INTO health VALUES(?,?)", (sid, state))
    record(
        db,
        channels,
        "offline" if state == "offline" else ("logs" if state else "recovered"),
        name,
        now,
        service=state if state and state != "offline" else None,
    )


def check_sensors(channels):
    now = time.time()
    with connection() as db:
        db.execute("BEGIN IMMEDIATE")
        for row in db.execute(
            "SELECT id,name FROM sensors WHERE revoked=0 AND last_seen<?", (now - 120,)
        ):
            health(db, channels, row["id"], row["name"], "offline", now)


def history(db, channels, user):
    devices = [
        hashlib.sha256(r[0].encode()).hexdigest()
        for r in db.execute("SELECT endpoint FROM devices WHERE user=?", (user,))
    ]
    items = []
    for r in db.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 200"):
        item = dict(r)
        item["timestamp"] = iso(item.pop("stamp"))
        item["deliveries"] = [
            dict(d)
            for d in db.execute(
                """SELECT channel,
            CASE WHEN sum(status='failed')>0 THEN 'failed' WHEN sum(status='pending')>0 THEN 'pending'
            ELSE 'sent' END status FROM deliveries WHERE alert=? GROUP BY channel""",
                (r["id"],),
            )
        ]
        items.append(item)
    return dict(
        items=items,
        devices=len(devices),
        device_ids=devices,
        channels=channels.active(db),
        public_key=channels.public_key,
    )


def deliver(channels, channel):
    """Single worker per channel. Commit only after transport success. Retry after a crash."""
    with connection() as db:
        now = time.time()
        target = db.execute(
            """SELECT device FROM deliveries WHERE channel=? AND status='pending'
            AND due<=? ORDER BY due,alert LIMIT 1""",
            (channel, now),
        ).fetchone()
        if not target:
            return
        if channel in configuration.load(db).paused:
            return
        device_id = target[0]
        rows = db.execute(
            """SELECT a.id,a.kind FROM deliveries d JOIN alerts a ON d.alert=a.id
            WHERE channel=? AND device=? AND status='pending' AND due<=? ORDER BY due,alert LIMIT 100""",
            (channel, device_id, now),
        ).fetchall()
        device = (
            db.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
            if device_id
            else None
        )
    if not rows:
        return
    labels = ", ".join(dict.fromkeys(LABELS[row["kind"]] for row in rows))
    payload = {
        "title": "Moneypot · " + ("Alarm" if len(rows) == 1 else f"{len(rows)} Alarme"),
        "body": f"{labels}. Details im Hive ab Alarm #{rows[0]['id']}.",
    }
    args = [(row["id"], channel, device_id) for row in rows]
    try:
        channels.send(channel, device, payload)
    except Exception as exc:
        gone = (
            isinstance(exc, WebPushException)
            and exc.response is not None
            and exc.response.status_code in (404, 410)
        )
        LOG.warning("Alarmversand fehlgeschlagen (%s, %s)", channel, type(exc).__name__)
        with connection() as db:
            if gone:
                db.execute("DELETE FROM devices WHERE id=?", (device_id,))
            else:
                db.executemany(
                    """UPDATE deliveries SET attempts=attempts+1,
                    status=CASE WHEN attempts>=5 THEN 'failed' ELSE 'pending' END,
                    due=?+min(900,15*(1<<attempts)) WHERE alert=? AND channel=? AND device=?""",
                    [(time.time(), *a) for a in args],
                )
    else:
        with connection() as db:
            db.executemany(
                "UPDATE deliveries SET status='sent' WHERE alert=? AND channel=? AND device=? AND status='pending'",
                args,
            )


async def loop(func, interval, *args):
    while True:
        try:
            await asyncio.to_thread(func, *args)
        except Exception as exc:
            LOG.error("Alarmdienst vorübergehend gestört (%s)", type(exc).__name__)
        await asyncio.sleep(interval)
