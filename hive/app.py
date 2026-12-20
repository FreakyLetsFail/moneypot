import asyncio
import hashlib
import json
import logging
import os
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from threading import Lock
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from argon2.exceptions import VerificationError
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import alerts, configuration
from .db import (
    EVENT_SELECT,
    connection,
    hasher,
    initialize,
    iso,
    prune,
    rows_as_events,
    snapshot,
)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Event(Strict):
    id: UUID
    timestamp: AwareDatetime
    source_ip: IPvAnyAddress
    port: int = Field(strict=True, ge=0, le=65535)
    service: str = Field(pattern=r"^[a-z0-9_-]{1,24}$")
    honeypot: Literal["cowrie", "opencanary", "windows", "zeek", "suricata"]
    kind: Literal["connection", "login", "command", "download", "request", "alert"]


class Batch(Strict):
    events: list[Event] = Field(max_length=200)
    unavailable: list[
        Literal["cowrie", "opencanary", "windows", "zeek", "suricata"]
    ] = Field(default_factory=list, max_length=5)


class Name(Strict):
    name: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.@-]{1,47}$")


class Login(Name):
    password: str = Field(min_length=12, max_length=256)


class PasswordChange(Strict):
    current_password: str = Field(min_length=12, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


class Account(Login):
    role: Literal["admin", "analyst"]


class Device(Strict):
    endpoint: str = Field(max_length=3072)


class PushKeys(Strict):
    p256dh: str = Field(pattern=r"^[A-Za-z0-9_-]{87}$")
    auth: str = Field(pattern=r"^[A-Za-z0-9_-]{22}$")


class Subscription(Device):
    keys: PushKeys
    expirationTime: float | None = None


class Window(Strict):
    hours: Literal[1, 24, 168] = 24
    sensor: str = Field(default="", max_length=40)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def audit(db, user, action, target):
    db.execute("INSERT INTO audit VALUES(?,?,?,?)", (time.time(), user, action, target))


def db_session():
    with connection() as db:
        yield db


def bearer(request: Request):
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(401, "Schlüssel fehlt.")
    return digest(auth[7:])


def create_app(demo=False):
    # HTTP client request logs can include secret workflow URLs.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    dummy = hasher.hash(secrets.token_hex())
    channels = alerts.Channels(demo)
    cookie = "preview" if demo else "__Host-mp"
    limits = defaultdict(deque)
    lock = Lock()

    def throttle(key, n, seconds):
        now = time.monotonic()
        with lock:
            bucket = limits[key]
            while bucket and now - bucket[0] > seconds:
                bucket.popleft()
            if len(bucket) >= n:
                raise HTTPException(
                    429, "Zu viele Anfragen. Bitte später erneut versuchen."
                )
            bucket.append(now)

    async def janitor():
        while True:
            await asyncio.sleep(3600)
            await asyncio.to_thread(prune)
            with lock:
                for key in list(limits):
                    if limits[key][-1] < time.monotonic() - 3600:
                        del limits[key]

    async def simulate():
        from .demo import tick

        while True:
            await asyncio.sleep(15)
            await asyncio.to_thread(tick)

    @asynccontextmanager
    async def lifespan(app):
        initialize()
        with connection() as db:
            configuration.load(db).policy()
        prune()
        task = asyncio.create_task(janitor())
        jobs = [
            task,
            asyncio.create_task(alerts.loop(alerts.check_sensors, 10, channels)),
        ]
        if demo:
            jobs.append(asyncio.create_task(simulate()))
        else:
            for channel in channels.enabled:
                jobs.append(
                    asyncio.create_task(
                        alerts.loop(alerts.deliver, 2, channels, channel)
                    )
                )
        try:
            yield
        finally:
            for job in jobs:
                job.cancel()
            await asyncio.gather(*jobs, return_exceptions=True)

    api = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    if demo:
        api.add_middleware(
            TrustedHostMiddleware,
            allowed_hosts=["127.0.0.1", "localhost", "testserver"],
        )

    @api.middleware("http")
    async def protect(req, call_next):
        if req.method not in ("GET", "HEAD"):
            if req.headers.get("sec-fetch-site", "same-origin") not in (
                "same-origin",
                "none",
            ):
                return Response(status_code=403)
            length = req.headers.get(
                "content-length", "0" if req.method == "DELETE" else ""
            )
            if (
                not length.isdecimal()
                or len(length) > 6
                or int(length) > 131072
                or "transfer-encoding" in req.headers
            ):
                return Response(status_code=413)
            if (
                req.url.path != "/api/v1/events"
                and req.headers.get("x-moneypot") != "1"
            ):
                return Response(status_code=403)
        response = await call_next(req)
        response.headers.update(
            {
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
                "Cross-Origin-Resource-Policy": "same-origin",
                "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
                "Cache-Control": "no-store",
            }
        )
        return response

    @api.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        return JSONResponse(
            {"detail": "Ungültige Eingabe. Bitte Format und Länge prüfen."},
            status_code=422,
        )

    @api.exception_handler(sqlite3.IntegrityError)
    async def duplicate(request, exc):
        return JSONResponse({"detail": "Eintrag existiert bereits."}, status_code=409)

    def current(request: Request, db=Depends(db_session, scope="function")):
        session = digest(request.cookies.get(cookie, ""))
        user = db.execute(
            """SELECT name,role FROM sessions JOIN users ON user=name WHERE digest=? AND expires>?""",
            (session, time.time()),
        ).fetchone()
        if not user:
            raise HTTPException(401, "Bitte anmelden.")
        return dict(user)

    def admin(user=Depends(current)):
        if user["role"] != "admin":
            raise HTTPException(403, "Nur für Administratoren.")
        return user["name"]

    def session(db, response, user):
        token = secrets.token_urlsafe(32)
        db.execute(
            "INSERT INTO sessions VALUES(?,?,?)",
            (digest(token), user, time.time() + 28800),
        )
        response.set_cookie(
            cookie,
            token,
            max_age=28800,
            secure=not demo,
            httponly=True,
            samesite="strict",
        )
        audit(db, user, "Anmeldung", user)
        return {"ok": True}

    @api.get("/healthz")
    def health():
        return {"ok": True}

    def ai_available():
        return bool(
            not demo
            and os.getenv("MP_AI_URL", "").startswith("https://")
            and os.getenv("MP_AI_MODEL")
        )

    @api.get("/api/session")
    def me(req: Request, db=Depends(db_session, scope="function")):
        try:
            user = current(req, db)
        except HTTPException:
            user = None
        return dict(
            user=user,
            demo=demo,
            ai=bool(
                user and ai_available() and "ai" not in configuration.load(db).paused
            ),
        )

    @api.post("/api/login")
    def login(
        payload: Login,
        req: Request,
        response: Response,
        db=Depends(db_session, scope="function"),
    ):
        throttle(("login", req.client.host if req.client else "local"), 12, 60)
        user = db.execute(
            "SELECT * FROM users WHERE name=?", (payload.name,)
        ).fetchone()
        try:
            hasher.verify(user["password"] if user else dummy, payload.password)
        except (VerificationError, ValueError):
            raise HTTPException(401, "Benutzername oder Passwort ist falsch.")
        db.execute("BEGIN IMMEDIATE")
        if not db.execute(
            "SELECT 1 FROM users WHERE name=? AND password=?",
            (user["name"], user["password"]),
        ).fetchone():
            raise HTTPException(401, "Bitte erneut anmelden.")
        db.execute(
            "DELETE FROM sessions WHERE digest=?",
            (digest(req.cookies.get(cookie, "")),),
        )
        return session(db, response, user["name"])

    if demo:

        @api.post("/api/preview")
        def preview(response: Response, db=Depends(db_session, scope="function")):
            return session(db, response, "alex")

    @api.post("/api/logout")
    def logout(
        req: Request, response: Response, db=Depends(db_session, scope="function")
    ):
        db.execute(
            "DELETE FROM sessions WHERE digest=?",
            (digest(req.cookies.get(cookie, "")),),
        )
        response.delete_cookie(
            cookie, secure=not demo, httponly=True, samesite="strict"
        )
        return {"ok": True}

    @api.post("/api/password")
    def change_password(
        payload: PasswordChange,
        response: Response,
        user=Depends(current),
        db=Depends(db_session, scope="function"),
    ):
        name = user["name"]
        if demo and name == "alex":
            raise HTTPException(403, "Das Demokonto hat kein Passwort.")
        throttle(("password", name), 5, 60)
        old = db.execute("SELECT password FROM users WHERE name=?", (name,)).fetchone()
        if not old or payload.current_password == payload.new_password:
            raise HTTPException(400, "Ein neues Passwort ist erforderlich.")
        try:
            hasher.verify(old[0], payload.current_password)
        except (VerificationError, ValueError):
            raise HTTPException(400, "Aktuelles Passwort ist falsch.")
        if not db.execute(
            "UPDATE users SET password=? WHERE name=? AND password=?",
            (hasher.hash(payload.new_password), name, old[0]),
        ).rowcount:
            raise HTTPException(409, "Zugang wurde zwischenzeitlich geändert.")
        db.execute("DELETE FROM sessions WHERE user=?", (name,))
        db.execute("DELETE FROM devices WHERE user=?", (name,))
        audit(db, name, "Passwort geändert", name)
        return session(db, response, name)

    def settings_response(plan):
        return dict(
            plan=plan,
            configured={**channels.enabled, "ai": ai_available()},
            caddy=configuration.caddyfile(plan),
        )

    @api.get("/api/settings")
    def settings(actor=Depends(admin), db=Depends(db_session, scope="function")):
        return settings_response(configuration.load(db))

    @api.put("/api/settings")
    def update_settings(
        plan: configuration.Configuration,
        actor=Depends(admin),
        db=Depends(db_session, scope="function"),
    ):
        throttle(("settings", actor), 30, 60)
        changed = configuration.store(db, plan)
        audit(db, actor, "Einstellungen geändert", changed)
        db.commit()
        return settings_response(plan)

    @api.get("/api/users")
    def users(actor=Depends(admin), db=Depends(db_session, scope="function")):
        return [
            dict(row) for row in db.execute("SELECT name,role FROM users ORDER BY name")
        ]

    @api.post("/api/users")
    def add_user(
        payload: Account, actor=Depends(admin), db=Depends(db_session, scope="function")
    ):
        db.execute(
            "INSERT INTO users VALUES(?,?,?)",
            (payload.name, hasher.hash(payload.password), payload.role),
        )
        audit(db, actor, "Konto angelegt", payload.name)
        return {"ok": True}

    @api.delete("/api/users/{name}")
    def remove_user(
        name: str, actor=Depends(admin), db=Depends(db_session, scope="function")
    ):
        if name.lower() == actor.lower() or (demo and name.lower() == "alex"):
            raise HTTPException(409, "Dieses Konto ist geschützt.")
        db.execute("BEGIN IMMEDIATE")
        if not db.execute(
            "DELETE FROM users WHERE name=? AND name<>?", (name, actor)
        ).rowcount:
            raise HTTPException(404, "Konto nicht gefunden.")
        if not db.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            raise HTTPException(409, "Der letzte Administrator ist geschützt.")
        audit(db, actor, "Konto entfernt", name)
        return {"ok": True}

    @api.post("/api/sensors")
    def add_sensor(
        payload: Name, actor=Depends(admin), db=Depends(db_session, scope="function")
    ):
        token = "mp_" + secrets.token_urlsafe(32)
        sid = str(uuid4())
        db.execute(
            "INSERT INTO sensors(id,name,digest) VALUES(?,?,?)",
            (sid, payload.name, digest(token)),
        )
        audit(db, actor, "Sensor angelegt", payload.name)
        return {"id": sid, "token": token}

    @api.delete("/api/sensors/{sid}")
    def revoke(
        sid: str, actor=Depends(admin), db=Depends(db_session, scope="function")
    ):
        row = db.execute(
            "UPDATE sensors SET revoked=1,digest=NULL WHERE id=? RETURNING name", (sid,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "Sensor nicht gefunden.")
        audit(db, actor, "Schlüssel widerrufen", row[0])
        return {"ok": True}

    @api.post("/api/v1/events")
    def ingest(
        batch: Batch,
        request: Request,
        token=Depends(bearer),
        db=Depends(db_session, scope="function"),
    ):
        if demo or request.headers.get("x-moneypot-dashboard"):
            raise HTTPException(403, "Kein Upload an diesem Zugang.")
        sensor = db.execute(
            "SELECT id,name FROM sensors WHERE digest=? AND revoked=0", (token,)
        ).fetchone()
        if not sensor:
            raise HTTPException(401, "Schlüssel ungültig.")
        throttle(("upload", sensor[0]), 600, 60)
        now = time.time()
        rows = []
        passive = {
            "windows": {"ad-login", "ad-lockout", "ad-kerberos"},
            "zeek": {"dns-canary"},
            "suricata": {"ids"},
        }
        passive_services = set().union(*passive.values())
        for e in batch.events:
            if (
                (e.honeypot not in passive and e.service in passive_services)
                or (not e.port and e.honeypot not in ("windows", "suricata"))
                or (
                    e.honeypot in passive
                    and (e.service not in passive[e.honeypot] or e.kind != "alert")
                )
            ):
                raise HTTPException(422, "Quelle, Typ oder Port ungültig.")
            stamp = e.timestamp.timestamp()
            ip = str(getattr(e.source_ip, "ipv4_mapped", None) or e.source_ip)
            if not 946684800 <= stamp <= now + 300 or "%" in ip:
                raise HTTPException(422, "Zeit oder IP ungültig.")
            rows.append(
                (
                    sensor[0],
                    str(e.id),
                    stamp,
                    ip,
                    e.port,
                    e.service,
                    e.honeypot,
                    e.kind,
                    None,  # Unused column in the original event schema
                    now,
                )
            )
        if not db.execute(
            "UPDATE sensors SET last_seen=? WHERE digest=?", (now, token)
        ).rowcount:
            raise HTTPException(401, "Schlüssel widerrufen.")
        policy = configuration.load(db).policy()
        for row in rows:
            if db.execute(
                "INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(sensor,id) DO NOTHING",
                row,
            ).rowcount:
                alerts.contact(
                    db, channels, policy, sensor["name"], row[3], row[5], row[7], now
                )
        alerts.health(
            db,
            channels,
            sensor["id"],
            sensor["name"],
            ",".join(sorted(set(batch.unavailable))),
            now,
        )
        db.commit()
        return {"accepted": len(rows)}

    @api.get("/api/snapshot")
    def overview(
        hours: int = Query(24, ge=1, le=168),
        sensor: str = Query("", max_length=40),
        user=Depends(current),
        db=Depends(db_session, scope="function"),
    ):
        return snapshot(db, hours, sensor, demo)

    @api.get("/api/evidence")
    def evidence(
        ip: IPvAnyAddress,
        start: AwareDatetime,
        end: AwareDatetime,
        sensor: str = Query("", max_length=40),
        user=Depends(current),
        db=Depends(db_session, scope="function"),
    ):
        if not 0 <= (end - start).total_seconds() <= 601:
            raise HTTPException(422, "Ungültiges Zeitfenster.")
        return rows_as_events(
            db.execute(
                f"""{EVENT_SELECT}
            WHERE source_ip=? AND stamp>=? AND stamp<? AND (?='' OR e.sensor=?)
            ORDER BY stamp DESC LIMIT 100""",
                (
                    str(ip),
                    start.timestamp(),
                    (end + timedelta(milliseconds=1)).timestamp(),
                    sensor,
                    sensor,
                ),
            )
        )

    @api.get("/api/alerts")
    def alert_list(user=Depends(current), db=Depends(db_session, scope="function")):
        return alerts.history(db, channels, user["name"])

    @api.post("/api/alerts/test")
    def test_delivery(actor=Depends(admin), db=Depends(db_session, scope="function")):
        if demo or not any(channels.targets(db)):
            raise HTTPException(409, "Kein aktiver Empfänger eingerichtet.")
        throttle(("test", actor), 2, 60)
        alerts.record(db, channels, "test", "Hive", time.time())
        audit(db, actor, "Testalarm", "Hive")
        return {"ok": True}

    @api.post("/api/push")
    def subscribe(
        sub: Subscription,
        user=Depends(current),
        db=Depends(db_session, scope="function"),
    ):
        if not channels.active(db)["push"]:
            raise HTTPException(409, "Web-Push ist nicht eingerichtet.")
        throttle(("push", user["name"]), 12, 60)
        if not alerts.valid_endpoint(sub.endpoint):
            raise HTTPException(422, "Nicht unterstützter Push-Anbieter.")
        keys = sub.keys.model_dump()
        try:
            alerts.validate_keys(keys)
        except ValueError:
            raise HTTPException(422, "Ungültige Push-Schlüssel.")
        db.execute("BEGIN IMMEDIATE")
        old = db.execute(
            "SELECT user FROM devices WHERE endpoint=?", (sub.endpoint,)
        ).fetchone()
        if old and old[0] != user["name"]:
            raise HTTPException(
                409, "Dieses Gerät ist mit einem anderen Konto verbunden."
            )
        if (
            not old
            and db.execute(
                "SELECT count(*) FROM devices WHERE user=?", (user["name"],)
            ).fetchone()[0]
            >= 8
        ):
            raise HTTPException(409, "Maximal acht Geräte pro Konto.")
        db.execute(
            "INSERT INTO devices(user,endpoint,keys) VALUES(?,?,?) ON CONFLICT(endpoint) DO UPDATE SET keys=excluded.keys",
            (user["name"], sub.endpoint, json.dumps(keys)),
        )
        audit(db, user["name"], "Push aktiviert", "Gerät")
        return {"ok": True}

    @api.delete("/api/push")
    def unsubscribe(
        sub: Device, user=Depends(current), db=Depends(db_session, scope="function")
    ):
        db.execute(
            "DELETE FROM devices WHERE user=? AND endpoint=?",
            (user["name"], sub.endpoint),
        )
        audit(db, user["name"], "Push entfernt", "Gerät")
        return {"ok": True}

    @api.delete("/api/push/all")
    def unsubscribe_all(
        user=Depends(current), db=Depends(db_session, scope="function")
    ):
        db.execute("DELETE FROM devices WHERE user=?", (user["name"],))
        audit(db, user["name"], "Push entfernt", "Alle eigenen Geräte")
        return {"ok": True}

    @api.get("/api/audit")
    def history(actor=Depends(admin), db=Depends(db_session, scope="function")):
        return [
            dict(timestamp=iso(r[0]), actor=r[1], action=r[2], target=r[3])
            for r in db.execute("SELECT * FROM audit ORDER BY stamp DESC LIMIT 200")
        ]

    @api.post("/api/analysis")
    def analysis(
        window: Window, user=Depends(current), db=Depends(db_session, scope="function")
    ):
        url = os.getenv("MP_AI_URL", "")
        model = os.getenv("MP_AI_MODEL", "")
        if (
            demo
            or not model
            or urlsplit(url).scheme != "https"
            or "ai" in configuration.load(db).paused
        ):
            raise HTTPException(503, "Kein HTTPS-Modell eingerichtet.")
        throttle(("ai", user["name"]), 5, 60)
        data = snapshot(db, window.hours, window.sensor, False)
        # No model access to free text, addresses, sensor names, or actions.
        metrics = {k: data[k] for k in ("hours", "total", "sources", "high")}
        metrics["counts"] = [i["count"] for i in data["series"]]
        metrics["services"] = {
            s["service"]: s["count"]
            for s in data["services"]
            if s["service"]
            in ("http", "ssh", "telnet", "redis", "mysql", "rdp", "ftp", "smb", "mssql")
        }
        headers = {}
        if os.getenv("MP_AI_KEY_FILE"):
            headers["Authorization"] = (
                "Bearer " + Path(os.environ["MP_AI_KEY_FILE"]).read_text().strip()
            )
        try:
            with httpx.Client(timeout=25, trust_env=False) as client:
                response = client.post(
                    url,
                    headers=headers,
                    json={
                        "model": model,
                        "max_tokens": 400,
                        "messages": [
                            {
                                "role": "system",
                                "content": "Analysiere Honeypot-Statistiken defensiv. Antworte in 3 kurzen deutschen Absätzen ohne Markdown. counts sind 48 Zeitfenster, high sind Befehle, Downloads und Warnungen. Nenne Befund, Unsicherheit und eine Prüfung. Keine Zuschreibungen.",
                            },
                            {"role": "user", "content": str(metrics)},
                        ],
                    },
                )
                response.raise_for_status()
                result = response.json()["choices"][0]["message"]["content"]
                if not isinstance(result, str) or not result.strip():
                    raise ValueError()
                return {"text": result[:4000]}
        except (httpx.HTTPError, ValueError, TypeError, KeyError, IndexError):
            raise HTTPException(502, "Analyse konnte nicht geladen werden.")

    dist = Path(__file__).resolve().parents[1] / "web/dist"
    if dist.is_dir():
        api.mount("/", StaticFiles(directory=dist, html=True))
    return api
