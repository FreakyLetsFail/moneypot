"""Standalone preview. Never opens an existing database or listens outside loopback."""

import os
import random
import secrets
import time
from tempfile import TemporaryDirectory

import uvicorn

from . import alerts, configuration
from .db import connection, initialize


def seed():
    rng = random.Random(384)
    now = time.time()
    pool = [f"10.42.{vlan}.{n}" for vlan in (10, 20, 30, 40) for n in range(100, 145)]
    services = [
        ("ssh", 2222),
        ("http", 8080),
        ("telnet", 2223),
        ("redis", 6379),
        ("mysql", 3306),
    ]
    names = [
        "buero-vlan10",
        "server-vlan20",
        "lager-vlan30",
        "vpn-vlan40",
        "labor-vlan50",
    ]
    with connection() as db:
        db.execute("INSERT INTO users VALUES('alex','disabled','admin')")
        for i, name in enumerate(names):
            db.execute(
                "INSERT INTO sensors VALUES(?,?,null,?,0)",
                (str(i), name, now - [5, 23, 11, 7, 10200][i]),
            )

        def event(age, ip, idx, service_id, kind):
            stamp = now - age
            service, port = services[service_id]
            pot = "cowrie" if service in ("ssh", "telnet") else "opencanary"
            return (
                str(idx),
                secrets.token_hex(12),
                stamp,
                ip,
                port,
                service,
                pot,
                kind,
                None,
                stamp,
            )

        def records():
            for i in range(7 * 48):
                height = rng.randint(1, 9) + {
                    2: 20,
                    8: 24,
                    9: 13,
                    15: 15,
                    20: 37,
                    21: 18,
                    22: 10,
                    27: 14,
                    32: 26,
                    33: 9,
                    37: 4,
                    39: 31,
                    40: 18,
                    46: 16,
                }.get(i % 48, 0)
                for _ in range(height):
                    age = (i + rng.random()) * 1800 + 400
                    idx = rng.randrange(4 if age < 10200 else 5)
                    ip = rng.choice(pool) if rng.random() < 0.30 else "10.42.1.5"
                    service = rng.choice((0, 1, 1, 2))
                    yield event(
                        age,
                        ip,
                        idx,
                        service,
                        "request" if service == 1 else "connection",
                    )
            for age, source, idx, service, kind in [
                (375, "10.42.30.18", 2, 1, "request"),
                (357, "10.42.30.18", 2, 0, "connection"),
                (343, "10.42.30.18", 2, 2, "connection"),
                (269, "10.42.40.36", 3, 4, "login"),
                (152, "10.42.10.73", 0, 0, "login"),
                (131, "10.42.10.73", 0, 0, "login"),
                (90, "10.42.10.73", 0, 0, "login"),
                (85, "10.42.20.91", 1, 3, "command"),
                (69, "10.42.10.24", 0, 0, "connection"),
                (42, "10.42.10.24", 2, 1, "request"),
                (8, "10.42.10.24", 1, 2, "connection"),
            ]:
                yield event(age, source, idx, service, kind)

        configuration.demo_plan(db)
        for age, source, service, idx, port in [
            (187, "windows", "ad-kerberos", 0, 0),
            (233, "zeek", "dns-canary", 1, 53),
            (310, "suricata", "ids", 3, 443),
        ]:
            db.execute(
                "INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    str(idx),
                    secrets.token_hex(12),
                    now - age,
                    f"10.42.{10 * (idx + 1)}.61",
                    port,
                    service,
                    source,
                    "alert",
                    None,
                    now - age,
                ),
            )
        db.executemany("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?)", records())

        policy = configuration.load(db).policy()
        for r in db.execute(
            """SELECT e.source_ip,e.service,e.kind,e.stamp,s.name FROM events e JOIN sensors s ON e.sensor=s.id
          WHERE e.stamp>? ORDER BY stamp""",
            (now - 86400,),
        ):
            alerts.contact(
                db,
                alerts.Channels(True),
                policy,
                r["name"],
                r["source_ip"],
                r["service"],
                r["kind"],
                r["stamp"],
            )


def tick():
    """Only simulate heartbeats for the four seeded online sensors."""
    now = time.time()
    with connection() as db:
        db.execute(
            """UPDATE sensors SET last_seen=?
            WHERE id IN ('0','1','2','3') AND revoked=0""",
            (now,),
        )
        db.execute(
            """INSERT INTO events
            SELECT sensor,?, ?,source_ip,port,service,honeypot,kind,country,?
            FROM events WHERE source_ip!='10.42.1.5' AND sensor IN (SELECT id FROM sensors WHERE revoked=0)
            ORDER BY random() LIMIT 1""",
            (secrets.token_hex(12), now, now),
        )

        r = db.execute(
            "SELECT e.*,s.name FROM events e JOIN sensors s ON e.sensor=s.id WHERE e.rowid=last_insert_rowid()"
        ).fetchone()
        if r and r["stamp"] == now:
            alerts.contact(
                db,
                alerts.Channels(True),
                configuration.load(db).policy(),
                r["name"],
                r["source_ip"],
                r["service"],
                r["kind"],
                now,
            )


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        os.environ["MP_DB"] = tmp + "/preview.sqlite"
        os.environ["MP_SCANNERS"] = "10.42.1.5"
        os.environ["MP_INTERNAL_CIDRS"] = "10.42.0.0/16"

        initialize()
        seed()
        from .app import create_app

        uvicorn.run(
            create_app(demo=True),
            host="127.0.0.1",
            port=int(os.getenv("MP_PORT", "8420")),
            proxy_headers=False,
        )
