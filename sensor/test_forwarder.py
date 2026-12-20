import json
import os
import select
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import urllib3

from forwarder import MAX_LINE, Hive, Spool, normalize

COWRIE = b'{"eventid":"cowrie.login.failed","timestamp":"2025-01-02T03:04:05Z","src_ip":"192.0.2.3","username":"SECRET","password":"SECRET"}\n'
CANARY = b'{"logtype":3000,"utc_time":"2025-01-02 03:04:05.001","src_host":"2001:db8::1","dst_port":8080,"logdata":{"url":"SECRET"}}\n'
TOKEN = "mp_" + "Z" * 43


class Logs(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.log = Path(temp.name) / "decoy.log"
        self.path = Path(temp.name) / "spool"
        self.spool = Spool(self.path, limit=2)
        self.addCleanup(self.spool.db.close)

    def test_stopped_decoy_with_quiet_but_valid_log(self):
        self.log.touch()
        self.spool.verify_listener = True
        marker = self.log.with_name(".listener-ok")
        marker.touch()
        logs = {"cowrie": str(self.log)}
        self.assertEqual(self.spool.poll(logs, 2), ())
        os.utime(marker, (0, 0))
        self.spool.poll(logs, 3)
        self.assertEqual(self.spool.poll(logs, 34), ("cowrie",))
        marker.touch()
        self.assertEqual(self.spool.poll(logs, 35), ())
        marker.unlink()
        marker.symlink_to(self.log)
        self.spool.poll(logs, 36)
        self.assertEqual(self.spool.poll(logs, 67), ("cowrie",))

    def test_only_allowlisted_metadata(self):
        for name, line, kind, port in [
            ("cowrie", COWRIE, "login", 2222),
            ("opencanary", CANARY, "request", 8080),
        ]:
            event = normalize(name, line)
            self.assertEqual((event["kind"], event["port"]), (kind, port))
            self.assertNotIn("SECRET", json.dumps(event))
        for line in (
            b"[]",
            b"null",
            b"\xff",
            COWRIE.replace(b"192.0.2.3", b"bad"),
            COWRIE.replace(b"2025", b"2999"),
        ):
            self.assertIsNone(normalize("cowrie", line))

    def test_internal_contacts_and_safe_unknown_types(self):
        for name, line, port, service, kind in [
            (
                "cowrie",
                COWRIE.replace(
                    b"cowrie.login.failed", b"cowrie.telnet.exploit_attempt"
                ),
                2223,
                "telnet",
                "alert",
            ),
            (
                "cowrie",
                COWRIE.replace(b"cowrie.login.failed", b"cowrie.session.file_upload"),
                2222,
                "ssh",
                "alert",
            ),
            (
                "cowrie",
                COWRIE.replace(b"cowrie.login.failed", b"cowrie.future.event"),
                2222,
                "ssh",
                "alert",
            ),
            (
                "opencanary",
                CANARY.replace(b"3000", b"9003").replace(b"8080", b"3306"),
                3306,
                "mysql",
                "connection",
            ),
            (
                "opencanary",
                CANARY.replace(b"3000", b"17001").replace(b"8080", b"6379"),
                6379,
                "redis",
                "command",
            ),
            ("opencanary", CANARY.replace(b"3000", b"99007"), 8080, "unknown", "alert"),
        ]:
            with self.subTest(service=service, kind=kind):
                event = normalize(name, line)
                self.assertEqual(
                    (event["port"], event["service"], event["kind"]),
                    (port, service, kind),
                )
                self.assertNotIn("SECRET", json.dumps(event))
                self.assertNotIn("future", json.dumps(event))
        for source, expected in (
            ("::ffff:10.1.2.3", "10.1.2.3"),
            ("fd00::7", "fd00::7"),
            ("172.16.0.2", "172.16.0.2"),
            ("192.168.3.8", "192.168.3.8"),
        ):
            record = {**json.loads(COWRIE), "protocol": "Telnet", "src_ip": source}
            event = normalize("cowrie", json.dumps(record).encode())
            self.assertEqual(
                (event["source_ip"], event["service"]), (expected, "telnet")
            )

    def test_reject_ambiguous_malformed_or_hostile_records(self):
        for line in (
            CANARY.replace(b"3000", b"3000.7"),
            CANARY.replace(b"8080", b"true"),
            CANARY.replace(b"8080", b"0"),
            CANARY.replace(b"8080", b"65536"),
            CANARY.replace(b"2001:db8::1", b"fe80::1%SECRET"),
            CANARY.replace(b"3000", b'3000,"logtype":3001'),
            b"[" * 3000 + b"]" * 3000,
            b" " * MAX_LINE + CANARY,
            b'{"logtype":1000}',
        ):
            self.assertIsNone(normalize("opencanary", line))
        self.assertIsNone(normalize("unknown", CANARY))
        self.assertIsNone(
            normalize(
                "cowrie",
                COWRIE.replace(b"cowrie.login.failed", b"cowrie.session.closed"),
            )
        )

    def test_missing_source_grace_recovery_and_repeated_outages(self):
        logs = {"cowrie": self.log, "opencanary": self.log.with_suffix(".json")}
        logs["opencanary"].write_bytes(b'{"logtype":1000}\n')
        with self.assertLogs("sensor"):
            self.assertEqual(self.spool.poll(logs, 0), ())
            self.assertEqual(self.spool.poll(logs, 119.9), ())
            self.assertEqual(self.spool.poll(logs, 120), ("cowrie",))
            self.log.write_bytes(COWRIE)
            self.assertEqual(self.spool.poll(logs, 121), ())
            self.log.unlink()
            self.assertEqual(self.spool.poll(logs, 122), ())
            self.assertEqual(self.spool.poll(logs, 151.9), ())
            self.assertEqual(self.spool.poll(logs, 152), ("cowrie",))
            logs["opencanary"].unlink()
            self.spool.poll(logs, 155)
            self.assertEqual(self.spool.poll(logs, 185), ("cowrie", "opencanary"))
            self.assertEqual(len(self.spool.batch()[1]), 1)

    def test_corruption_and_recovery_without_raw_log_retention(self):
        logs = {"cowrie": self.log}
        self.log.write_bytes(b"SECRET broken json\n")
        with self.assertLogs("sensor") as captured:
            self.assertEqual(self.spool.poll(logs, 0), ())
            self.assertEqual(self.spool.poll(logs, 120), ("cowrie",))
            with self.log.open("ab") as file:
                file.write(COWRIE)
            self.assertEqual(self.spool.poll(logs, 121), ())
            with self.log.open("ab") as file:
                file.write(COWRIE[:-1])
            self.assertEqual(self.spool.poll(logs, 125), ())
            self.assertEqual(self.spool.poll(logs, 155), ("cowrie",))
            with self.log.open("ab") as file:
                file.write(b"\n")
            self.assertEqual(self.spool.poll(logs, 156), ())
            self.assertEqual(len(self.spool.batch()[1]), 2)
        self.assertNotIn("SECRET", str(captured.output))
        self.assertNotIn(b"SECRET", self.path.read_bytes())

    def test_cursor_survives_restart_and_rotation(self):
        self.log.write_bytes(COWRIE + COWRIE[:-1])
        self.spool.tail("cowrie", self.log)
        original = self.spool.batch()
        self.assertEqual(len(original[1]), 1)
        spool = Spool(self.path)
        self.addCleanup(spool.db.close)
        spool.tail("cowrie", self.log)
        self.assertEqual(spool.batch(), original)
        with self.log.open("ab") as file:
            file.write(b"\n")
        spool.tail("cowrie", self.log)
        self.log.rename(self.log.with_suffix(".old"))
        self.log.write_bytes(COWRIE)
        spool.tail("cowrie", self.log)
        spool.acknowledge(original[0])
        self.assertEqual(len(spool.batch()[1]), 2)

    def test_bounded_queue_and_long_lines(self):
        self.log.write_bytes(b"x" * (MAX_LINE + 1) + COWRIE + COWRIE * 3)
        self.assertEqual(self.spool.tail("cowrie", self.log), 1)
        self.assertEqual(len(self.spool.batch()[1]), 2)
        self.assertNotIn(b"SECRET", self.path.read_bytes())

    def test_deny_symlink_and_fifo(self):
        self.log.symlink_to(self.path)
        with self.assertRaises(OSError):
            self.spool.tail("cowrie", self.log)
        self.log.unlink()
        os.mkfifo(self.log)
        with self.assertRaises(OSError):
            self.spool.tail("cowrie", self.log)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append((self.path, self.headers, body))
        self.send_response(self.server.code)
        self.send_header("Location", "/redirect")
        self.end_headers()
        self.wfile.write(self.server.reply)

    def do_CONNECT(self):
        self.server.requests.append((self.path, self.headers))
        # Fixed test destination, never use client input for routing.
        with socket.create_connection(self.server.target, timeout=3) as upstream:
            self.send_response(200)
            self.end_headers()
            peers = {upstream: self.connection, self.connection: upstream}
            while readable := select.select(list(peers), [], [], 3)[0]:
                for source in readable:
                    buf = source.recv(65536)
                    if not buf:
                        return
                    peers[source].sendall(buf)


class Transport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.cert = Path(temp.name) / "test.pem"
        key = Path(temp.name) / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-days",
                "1",
                "-keyout",
                key,
                "-out",
                cls.cert,
            ],
            capture_output=True,
            check=True,
        )
        cls.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.tls.load_cert_chain(cls.cert, key)

    def server(self, tls=True):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        if tls:
            server.socket = self.tls.wrap_socket(server.socket, server_side=True)
        server.requests = []
        server.code = 200
        server.reply = b'{"accepted":0}'
        threading.Thread(target=server.serve_forever, args=(0.03,), daemon=True).start()
        return server

    def setUp(self):
        self.hive = self.server()
        self.url = f"https://127.0.0.1:{self.hive.server_port}"

    def test_https_required(self):
        with self.assertRaises(ValueError):
            Hive("http://127.0.0.1", TOKEN)
        with self.assertRaises(urllib3.exceptions.SSLError):
            Hive(self.url, TOKEN).post([])
        self.assertFalse(self.hive.requests)

    def test_ack_and_no_redirects(self):
        hive = Hive(self.url, TOKEN, ca_file=self.cert)
        self.hive.code = 307
        self.assertEqual(hive.post([]), "HTTP 307")
        self.assertEqual(len(self.hive.requests), 1)
        self.hive.code = 200
        self.assertTrue(hive.post([normalize("cowrie", COWRIE)]))
        self.hive.reply = b'{"accepted":true}'
        self.assertTrue(hive.post([normalize("cowrie", COWRIE)]))
        self.hive.reply = b'{"accepted":1}'
        self.assertIsNone(hive.post([normalize("cowrie", COWRIE)]))

    def test_health_changes_on_empty_heartbeat_and_event_batches(self):
        hive = Hive(self.url, TOKEN, ca_file=self.cert)
        self.assertIsNone(hive.post([], ("cowrie", "opencanary")))
        self.assertEqual(
            self.hive.requests[-1][2],
            {"events": [], "unavailable": ["cowrie", "opencanary"]},
        )
        self.assertIsNone(hive.post([], ()))
        self.assertEqual(self.hive.requests[-1][2], {"events": []})
        self.hive.reply = b'{"accepted":1}'
        event = normalize("opencanary", CANARY)
        self.assertIsNone(hive.post([event], ("cowrie",)))
        self.assertEqual(
            self.hive.requests[-1][2], {"events": [event], "unavailable": ["cowrie"]}
        )

    def test_connect_and_credential_separation(self):
        for scheme in ("http", "https"):
            with self.subTest(scheme=scheme):
                proxy = self.server(tls=scheme == "https")
                proxy.target = self.hive.server_address
                uri = f"{scheme}://user:pass@127.0.0.1:{proxy.server_port}"
                self.assertIsNone(Hive(self.url, TOKEN, uri, self.cert).post([]))
                proxy_path, proxy_headers = proxy.requests[0]
                self.assertEqual(proxy_path, self.url.split("//")[1])
                self.assertIn("Proxy-Authorization", proxy_headers)
                self.assertNotIn("Authorization", proxy_headers)
                path, headers, body = self.hive.requests[-1]
                self.assertEqual(path, "/api/v1/events")
                self.assertNotIn("Proxy-Authorization", headers)
                self.assertEqual(headers["Authorization"], f"Bearer {TOKEN}")
                self.assertEqual(body, {"events": []})
