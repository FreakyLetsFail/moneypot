"""Outbound-only Moneypot forwarder. Treat both log files as hostile input."""

import json
import logging
import os
import random
import re
import sqlite3
import ssl
import stat
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import unquote, urlsplit
from uuid import uuid4

import urllib3

logger = logging.getLogger("sensor")
COWRIE = {
    "cowrie.session.connect": "connection",
    "cowrie.login.failed": "login",
    "cowrie.login.success": "login",
    "cowrie.command.input": "command",
    "cowrie.session.file_download": "download",
    "cowrie.session.file_download.failed": "download",
    "cowrie.direct-tcpip.request": "request",
    "cowrie.command.chpasswd": "command",
    "cowrie.command.success": "command",
    "cowrie.command.failed": "command",
    "cowrie.session.input": "command",
    "cowrie.session.file_upload": "alert",
    "cowrie.client.kex_unexpected": "alert",
    "cowrie.client.malformed_packet": "alert",
    "cowrie.telnet.exploit_attempt": "alert",
    "cowrie.telnet.exploit_success": "alert",
    "cowrie.telnet.error": "alert",
    "cowrie.direct-tcpip.data": "alert",
    "cowrie.direct-tcpip.tunnel": "alert",
    "cowrie.direct-tcpip.redirect": "alert",
    "cowrie.tunnelproxy-tcpip.data": "alert",
}
# Routine frame metadata and local enrichment results aren't new contacts.
COWRIE_NOISE = {
    "cowrie.session.closed",
    "cowrie.session.params",
    "cowrie.telnet.option",
    "cowrie.client.fingerprint",
    "cowrie.client.kex",
    "cowrie.client.size",
    "cowrie.client.var",
    "cowrie.client.version",
    "cowrie.log.closed",
    "cowrie.log.open",
    "cowrie.direct-tcpip.ja4",
    "cowrie.direct-tcpip.ja4h",
}
CANARY = {
    2000: ("ftp", "login"),
    2001: ("ftp", "connection"),
    3000: ("http", "request"),
    3001: ("http", "login"),
    3002: ("http", "request"),
    3003: ("http", "request"),
    4000: ("ssh", "connection"),
    4002: ("ssh", "login"),
    5000: ("smb", "request"),
    5001: ("portscan", "alert"),
    5002: ("portscan", "alert"),
    5003: ("portscan", "alert"),
    5004: ("portscan", "alert"),
    5005: ("portscan", "alert"),
    6001: ("telnet", "login"),
    6002: ("telnet", "connection"),
    7001: ("http_proxy", "login"),
    8001: ("mysql", "login"),
    9001: ("mssql", "login"),
    9002: ("mssql", "login"),
    9003: ("mysql", "connection"),
    10001: ("tftp", "request"),
    11001: ("ntp", "alert"),
    12001: ("vnc", "connection"),
    13001: ("snmp", "command"),
    14001: ("rdp", "connection"),
    15001: ("sip", "request"),
    16001: ("git", "request"),
    17001: ("redis", "command"),
    18001: ("tcp", "connection"),
    18002: ("tcp", "connection"),
    18003: ("tcp", "alert"),
    18004: ("tcp", "request"),
    18005: ("tcp", "request"),
    19001: ("llmnr", "alert"),
    20001: ("mongodb", "login"),
}
MAX_LINE = 64 * 1024
BATCH = 200
HEARTBEAT = 30


SOURCES = ("cowrie", "opencanary")
INVALID = (ValueError, KeyError, TypeError, RecursionError, OverflowError)


def _number(value):
    # Reject booleans, floating point, whitespace, and implicit truncation.
    if type(value) is int or (
        isinstance(value, str) and re.fullmatch(r"[0-9]{1,6}", value)
    ):
        return int(value)
    raise ValueError("number")


def _unique(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate key")
    return record


def _parse(honeypot, line):
    """Raise for broken lines, return None for valid operational noise."""
    if len(line) > MAX_LINE:
        raise ValueError("line")
    record = json.loads(line.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(record, dict):
        raise TypeError("object")
    if honeypot == "cowrie":
        code = record["eventid"]
        if not re.fullmatch(r"cowrie\.[a-z0-9_.-]{1,100}", code):
            raise ValueError("eventid")
        if code in COWRIE_NOISE or code.startswith(
            (
                "cowrie.abuseipdb.",
                "cowrie.greynoise.",
                "cowrie.malwarebazaar.",
                "cowrie.proxy.",
                "cowrie.otx.",
                "cowrie.reversedns.",
                "cowrie.urlhaus.",
                "cowrie.virustotal.",
            )
        ):
            return None
        kind = COWRIE.get(code, "alert")
        protocol = record.get("protocol", "")
        if not isinstance(protocol, str):
            raise ValueError("protocol")
        telnet = (
            protocol.lower() == "telnet"
            or code.startswith("cowrie.telnet.")
            or record.get("dst_port") in (23, 2223, "23", "2223")
        )
        service, port = ("telnet", 2223) if telnet else ("ssh", 2222)
        source = record["src_ip"]
        stamp = record["timestamp"]
    elif honeypot == "opencanary":
        code = _number(record["logtype"])
        if 1000 <= code <= 1006 or code == 4001:
            return None
        if not 1007 <= code <= 999999:
            raise ValueError("logtype")
        service, kind = CANARY.get(code, ("unknown", "alert"))
        port = _number(record["dst_port"])
        source = record["src_host"]
        stamp = record.get("utc_time") or record["local_time"]
    else:
        raise ValueError("source")

    if not isinstance(source, str) or "%" in source or not 1 <= port <= 65535:
        raise ValueError("endpoint")
    address = ip_address(source)
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    timestamp = datetime.fromisoformat(stamp)
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)
    timestamp = timestamp.astimezone(UTC)
    if timestamp.year < 2000 or timestamp > datetime.now(UTC) + timedelta(minutes=5):
        raise ValueError("timestamp")
    return {
        "id": str(uuid4()),
        "timestamp": timestamp.isoformat().replace("+00:00", "Z"),
        "source_ip": str(address),
        "port": port,
        "service": service,
        "honeypot": honeypot,
        "kind": kind,
    }


def normalize(honeypot, line):
    """Build new objects from allowlisted fields only, never copy nested data."""
    try:
        return _parse(honeypot, line)
    except INVALID:
        return None


class LogHealth:
    """Track sustained failures with a longer grace period on first startup."""

    def __init__(self):
        self.seen = set()
        self.failed_since = {}

    def observe(self, name, healthy, now):
        if healthy:
            self.seen.add(name)
            if self.failed_since.pop(name, None) is not None:
                logger.info("%s wieder lesbar", name)
        elif name not in self.failed_since:
            self.failed_since[name] = now
            logger.warning(
                "%s fehlt, ist unlesbar oder enthält fehlerhafte Daten", name
            )

    def unavailable(self, now):
        return tuple(
            name
            for name, start in self.failed_since.items()
            if now - start >= (30 if name in self.seen else 120)
        )


class Spool:
    """Only the main thread touches SQLite. Cursors advance with queue writes."""

    def __init__(self, path, limit=50000):
        self.db = sqlite3.connect(path)
        self.limit = limit
        self.health = LogHealth()
        self.verify_listener = os.getenv("MP_LISTENER_HEALTH") == "1"
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS cursors(
                source TEXT PRIMARY KEY, identity TEXT, pos INTEGER, skipping INTEGER
            );
            CREATE TABLE IF NOT EXISTS broken(source TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS queue(seq INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT);
        """)

    def poll(self, logs, now):
        for name, path in logs.items():
            try:
                dropped = self.tail(name, path)
                if dropped:
                    logger.warning("Puffer voll, %d älteste Einträge entfernt", dropped)
                unreadable = self.db.execute(
                    "SELECT 1 FROM broken WHERE source=?", (name,)
                ).fetchone()
                if self.verify_listener:
                    marker = Path(path).parent / ".listener-ok"
                    info = marker.lstat()
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or not -5 <= time.time() - info.st_mtime <= 60
                    ):
                        raise OSError("Fehlendes Lebenszeichen")
                self.health.observe(name, not unreadable, now)
            except OSError:
                self.health.observe(name, False, now)
        return self.health.unavailable(now)

    def tail(self, name, path):
        # The mount directory is controlled by the operator. Never follow a
        # symlink or block on a FIFO planted inside it by a compromised decoy.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OSError("Unzulässige Logdatei")
            identity = f"{info.st_dev}/{info.st_ino}"
            cursor = self.db.execute(
                "SELECT identity, pos, skipping FROM cursors WHERE source=?", (name,)
            ).fetchone()
            skipping = False
            if cursor and cursor[0] == identity and cursor[1] <= info.st_size:
                stream.seek(cursor[1])
                skipping = cursor[2]
            start = stream.tell()
            pending = []
            valid = broken = False
            for _ in range(500):
                pos = stream.tell()
                line = stream.readline(MAX_LINE + 1)
                if not line:
                    break
                if len(line) > MAX_LINE:
                    broken = True
                    skipping = not line.endswith(b"\n")
                elif not line.endswith(b"\n"):
                    broken = True
                    stream.seek(pos)  # partial final line, wait for the writer
                    break
                elif skipping:
                    broken = True
                    skipping = False
                else:
                    try:
                        event = _parse(name, line)
                    except INVALID:
                        broken = True
                    else:
                        valid = True
                        if event:
                            pending.append((json.dumps(event, separators=(",", ":")),))
                if stream.tell() - start >= 2 * 1024 * 1024:
                    break
            end = stream.tell()
        if start == end and cursor and cursor[0] == identity and cursor[1] == end:
            if broken:
                with self.db:
                    self.db.execute("INSERT OR IGNORE INTO broken VALUES (?)", (name,))
            return 0
        with self.db:
            if broken and not valid:
                self.db.execute("INSERT OR IGNORE INTO broken VALUES (?)", (name,))
            else:
                self.db.execute("DELETE FROM broken WHERE source=?", (name,))
            self.db.executemany("INSERT INTO queue(event) VALUES (?)", pending)
            self.db.execute(
                "INSERT OR REPLACE INTO cursors VALUES (?,?,?,?)",
                (name, identity, end, skipping),
            )
            excess = (
                self.db.execute("SELECT COUNT(*) FROM queue").fetchone()[0] - self.limit
            )
            if excess > 0:
                self.db.execute(
                    "DELETE FROM queue WHERE seq IN "
                    "(SELECT seq FROM queue ORDER BY seq LIMIT ?)",
                    (excess,),
                )
        return max(0, excess)

    def batch(self):
        rows = self.db.execute(
            "SELECT seq,event FROM queue ORDER BY seq LIMIT ?", (BATCH,)
        ).fetchall()
        return (rows[-1][0] if rows else 0), [json.loads(row[1]) for row in rows]

    def acknowledge(self, seq):
        with self.db:
            self.db.execute("DELETE FROM queue WHERE seq <= ?", (seq,))


def origin(value, proxy=False):
    if any(c.isspace() or ord(c) < 32 or c in "\\?#" for c in value):
        raise ValueError("URL")
    parsed = urlsplit(value)
    if (
        parsed.scheme not in (("https", "http") if proxy else ("https",))
        or not parsed.hostname
        or parsed.path not in ("", "/")
        or parsed.port == 0
        or (parsed.username is not None and not proxy)
    ):
        raise ValueError("URL")
    return parsed


class Hive:
    def __init__(self, url, token, proxy="", ca_file=None):
        if not re.fullmatch(r"mp_[A-Za-z0-9_-]{43}", token):
            raise ValueError("Sensor-Token")
        self.endpoint = f"https://{origin(url).netloc}/api/v1/events"
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept-Encoding": "identity",
        }
        tls = ssl.create_default_context(cafile=ca_file or None)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        if proxy:
            parsed = origin(proxy, proxy=True)
            headers = {}
            if parsed.username is not None:
                auth = unquote(parsed.username) + ":" + unquote(parsed.password or "")
                headers = urllib3.make_headers(proxy_basic_auth=auth)
            # Keep proxy credentials outside the tunneled Hive request.
            address = parsed.scheme + "://" + parsed.netloc.rsplit("@", 1)[-1]
            self.http = urllib3.ProxyManager(
                address, proxy_headers=headers, proxy_ssl_context=tls, ssl_context=tls
            )
        else:
            self.http = urllib3.PoolManager(ssl_context=tls)

    def post(self, events, unavailable=()):
        payload = {"events": events}
        if unavailable:
            payload["unavailable"] = [s for s in SOURCES if s in unavailable]
        response = self.http.request(
            "POST",
            self.endpoint,
            headers=self.headers,
            body=json.dumps(payload, separators=(",", ":")).encode(),
            timeout=urllib3.Timeout(connect=5, read=10),
            retries=False,
            redirect=False,
            preload_content=False,
            decode_content=False,
        )
        try:
            if response.status != 200:
                return f"HTTP {response.status}"
            data = response.read(4097)
            if len(data) <= 4096:
                result = json.loads(data)
                if (
                    isinstance(result, dict)
                    and type(result.get("accepted")) is int
                    and result["accepted"] == len(events)
                ):
                    return None
            return "Ungültige Quittung"
        finally:
            response.close()
            response.release_conn()


def run():
    os.umask(0o077)
    proxy_path = os.getenv("PROXY_URL_FILE")
    proxy = (
        Path(proxy_path).read_text().strip()
        if proxy_path
        else os.getenv("PROXY_URL", "")
    )
    if proxy_path and not proxy:
        raise ValueError("Leere Proxy-Datei")
    token = (
        Path(os.getenv("SENSOR_TOKEN_FILE", "/run/secrets/sensor_token"))
        .read_text()
        .strip()
    )
    hive = Hive(os.environ["HIVE_URL"], token, proxy, os.getenv("CA_FILE"))
    spool = Spool("/var/lib/moneypot/queue.sqlite3")
    logs = {
        "cowrie": os.getenv("COWRIE_LOG", "/logs/cowrie/cowrie.json"),
        "opencanary": os.getenv("OPENCANARY_LOG", "/logs/opencanary/opencanary.log"),
    }
    reported = sending = ()
    retry = 1
    next_send = next_heartbeat = 0
    in_flight = None
    seq = 0
    with ThreadPoolExecutor(max_workers=1) as worker:
        while True:
            now = time.monotonic()
            unavailable = spool.poll(logs, now)
            if in_flight and in_flight.done():
                try:
                    error = in_flight.result()
                except Exception as exc:  # noqa: BLE001 - prevent secret leakage via tracebacks
                    error = type(exc).__name__  # exceptions may contain credentials
                if error:
                    logger.warning("Hive-Übertragung fehlgeschlagen (%s)", error)
                    next_send = now + random.uniform(retry / 2, retry)
                    retry = min(60, retry * 2)
                else:
                    spool.acknowledge(seq)
                    reported = sending
                    next_heartbeat = now + HEARTBEAT
                    retry = 1
                in_flight = None
            if not in_flight and now >= next_send:
                seq, events = spool.batch()
                if events or now >= next_heartbeat or unavailable != reported:
                    sending = unavailable
                    in_flight = worker.submit(hive.post, events, sending)
            time.sleep(0.25)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        run()
    except Exception as exc:  # noqa: BLE001 - prevent secret leakage via tracebacks
        logger.error(
            "Sensor gestoppt. Konfiguration und Speicher prüfen (%s)",
            type(exc).__name__,
        )
        raise SystemExit(1) from None
