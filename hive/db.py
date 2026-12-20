import os
import sqlite3
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from argon2 import PasswordHasher

from . import configuration
from .internal import summarize

hasher = PasswordHasher()
SCHEMA = """
CREATE TABLE IF NOT EXISTS configuration(id INTEGER PRIMARY KEY CHECK(id=1),config TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users(
 name TEXT PRIMARY KEY COLLATE NOCASE, password TEXT NOT NULL, role TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
 digest TEXT PRIMARY KEY, user TEXT REFERENCES users(name) ON DELETE CASCADE, expires REAL
);
CREATE TABLE IF NOT EXISTS sensors(
 id TEXT PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE, digest TEXT UNIQUE, last_seen REAL, revoked INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events(
 sensor TEXT REFERENCES sensors(id), id TEXT, stamp REAL NOT NULL, source_ip TEXT NOT NULL, port INTEGER,
 service TEXT, honeypot TEXT, kind TEXT, country TEXT, received REAL NOT NULL, PRIMARY KEY(sensor,id)
);
CREATE INDEX IF NOT EXISTS ev_time ON events(stamp);
CREATE INDEX IF NOT EXISTS ev_sensor_time ON events(sensor,stamp);
CREATE INDEX IF NOT EXISTS ev_received ON events(received);
CREATE INDEX IF NOT EXISTS ev_ip ON events(source_ip);
CREATE TABLE IF NOT EXISTS alerts(
 id INTEGER PRIMARY KEY AUTOINCREMENT,stamp REAL NOT NULL,kind TEXT NOT NULL,sensor TEXT NOT NULL,
 source_ip TEXT,service TEXT,count INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS alerts_group ON alerts(sensor,source_ip,kind,service,stamp);
CREATE TABLE IF NOT EXISTS health(sensor TEXT PRIMARY KEY REFERENCES sensors(id),state TEXT);
CREATE TABLE IF NOT EXISTS devices(
 id INTEGER PRIMARY KEY AUTOINCREMENT,user TEXT REFERENCES users(name) ON DELETE CASCADE,
 endpoint TEXT UNIQUE NOT NULL, keys TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS deliveries(
 alert INTEGER REFERENCES alerts(id) ON DELETE CASCADE,channel TEXT NOT NULL, device INTEGER NOT NULL,
 due REAL NOT NULL, attempts INTEGER DEFAULT 0,status TEXT DEFAULT 'pending', PRIMARY KEY(alert,channel,device)
);
CREATE INDEX IF NOT EXISTS deliveries_ready ON deliveries(channel,status,due);
CREATE TRIGGER IF NOT EXISTS device_removed AFTER DELETE ON devices
BEGIN
 UPDATE deliveries SET status='failed' WHERE channel='push' AND device=old.id AND status='pending';
END;

CREATE TABLE IF NOT EXISTS audit(stamp REAL, actor TEXT, action TEXT, target TEXT);
"""


@contextmanager
def connection():
    path = Path(os.getenv("MP_DB", "data/hive.sqlite"))
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    try:
        with db:
            yield db
    finally:
        db.close()


def initialize():
    with connection() as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(SCHEMA)


def prune():
    with connection() as db:
        now = time.time()
        cutoff = now - configuration.load(db).retention * 86400
        db.execute("DELETE FROM events WHERE received<?", (cutoff,))
        db.execute("DELETE FROM audit WHERE stamp<?", (cutoff,))
        db.execute("DELETE FROM sessions WHERE expires<=?", (now,))
        db.execute("DELETE FROM alerts WHERE stamp<?", (cutoff,))


def iso(stamp):
    if not stamp:
        return None
    # fromtimestamp rounds to the nearest microsecond. At a millisecond
    # boundary that can move an event outside its own evidence window.
    value = datetime.fromtimestamp(stamp, UTC)
    if value.timestamp() > stamp:
        value -= timedelta(microseconds=1)
    return value.isoformat(timespec="milliseconds")


def rows_as_events(rows):
    events = []
    for row in rows:
        event = dict(row)
        event["timestamp"] = iso(event.pop("stamp"))
        events.append(event)
    return events


EVENT_SELECT = """SELECT e.id,e.stamp,e.source_ip,e.port,e.kind,e.service,e.honeypot,s.name AS sensor
        FROM events e JOIN sensors s ON e.sensor=s.id"""


def snapshot(db, hours, selected, demo, policy=None):
    now = time.time()
    start = now - hours * 3600
    width = hours * 75
    args = {"start": start, "end": now, "sensor": selected}
    plan = configuration.load(db)
    zones = {sid: z.site + " · " + z.name for z in plan.zones for sid in z.sensors}
    sensors = [
        dict(
            id=r["id"],
            name=r["name"],
            zone=zones.get(r["id"]),
            last_seen=iso(r["last_seen"]),
            online=bool(not r["revoked"] and (r["last_seen"] or 0) > now - 120),
            revoked=bool(r["revoked"]),
            count=r["n"],
        )
        for r in db.execute(
            """SELECT *, (SELECT count(*) FROM events e WHERE e.sensor=s.id AND stamp BETWEEN ? AND ?) n
        FROM sensors s ORDER BY revoked, name""",
            (start, now),
        )
    ]
    series = [
        dict(timestamp=iso(start + i * width), count=0, high=0, sources=0)
        for i in range(48)
    ]
    for row in db.execute(
        """SELECT min(47,CAST((stamp-:start)/:width AS INTEGER)) AS bucket, count(*) n,
        count(distinct source_ip) sources, sum(kind in ('command','download','alert')) high
        FROM events WHERE stamp BETWEEN :start AND :end
        AND (:sensor='' OR sensor=:sensor) GROUP BY bucket""",
        dict(args, width=width),
    ):
        series[row["bucket"]].update(
            count=row["n"], sources=row["sources"], high=row["high"]
        )

    services = [
        dict(row)
        for row in db.execute(
            """SELECT service, count(*) AS count FROM events
            WHERE stamp BETWEEN :start AND :end AND (:sensor='' OR sensor=:sensor)
            AND service IS NOT NULL GROUP BY service ORDER BY count DESC,service LIMIT 250""",
            args,
        )
    ]

    events = rows_as_events(
        db.execute(
            f"""{EVENT_SELECT} WHERE stamp BETWEEN :start AND :end
            AND (:sensor='' OR e.sensor=:sensor) ORDER BY stamp DESC LIMIT 500""",
            args,
        )
    )
    activity = db.execute(
        """SELECT e.stamp,e.source_ip,e.service,e.kind,s.name AS sensor
        FROM events e JOIN sensors s ON e.sensor=s.id
        WHERE stamp BETWEEN :start AND :end AND (:sensor='' OR e.sensor=:sensor)
        ORDER BY e.source_ip, e.stamp""",
        args,
    )
    findings = summarize(activity, policy or plan.policy(), iso)
    return dict(
        demo=demo,
        hours=hours,
        selected=selected,
        total=sum(s["count"] for s in series),
        high=sum(s["high"] for s in series),
        sources=db.execute(
            """SELECT count(distinct source_ip) FROM events
            WHERE stamp BETWEEN :start AND :end AND (:sensor='' OR sensor=:sensor)""",
            args,
        ).fetchone()[0],
        sensors=sensors,
        series=series,
        findings=findings,
        services=services,
        events=events,
    )
