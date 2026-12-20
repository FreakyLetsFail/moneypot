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
from unittest.mock import patch

import urllib3
from forwarder import MAX_LINE, Hive, Spool, configured_logs, normalize, parse_domains

COWRIE = b'{"eventid":"cowrie.login.failed","timestamp":"2025-01-02T03:04:05Z","src_ip":"192.0.2.3","username":"SECRET","password":"SECRET"}\n'
CANARY = b'{"logtype":3000,"utc_time":"2025-01-02 03:04:05.001","src_host":"2001:db8::1","dst_port":8080,"logdata":{"url":"SECRET"}}\n'
TOKEN = "mp_" + "Z" * 43


class Logs(unittest.TestCase):
    def setUp(self):
        # Do not let a local Compose profile change the upgrade-default tests.
        self.enterContext(
            patch.dict(
                os.environ,
                MP_SSH_PORT="",
                MP_TELNET_PORT="",
                MP_HTTP_PORT="",
                MP_LISTENER_HEALTH="",
            )
        )
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.log = Path(temp.name) / "decoy.log"
        self.path = Path(temp.name) / "spool"
        self.spool = Spool(self.path, limit=2)
        self.addCleanup(self.spool.db.close)

    def test_published_ports_preserve_imports_and_previous_queue_entries(self):
        dedicated = {"MP_SSH_PORT": "22", "MP_TELNET_PORT": "23", "MP_HTTP_PORT": "80"}
        high = {"MP_SSH_PORT": "2222", "MP_TELNET_PORT": "2223", "MP_HTTP_PORT": "8080"}
        telnet = COWRIE.replace(b"{", b'{"dst_port":2223,')
        ids = b'{"event_type":"alert","src_ip":"10.0.0.5","dest_port":8080,"timestamp":"2025-01-03T00:00:00Z"}'
        for env, expected in (
            (dedicated, [22, 23, 80]),
            (high, [2222, 2223, 8080]),
            ({}, [2222, 2223, 8080]),
        ):
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True):
                events = [
                    normalize("cowrie", COWRIE),
                    normalize("cowrie", telnet),
                    normalize("opencanary", CANARY),
                    normalize(
                        "opencanary",
                        CANARY.replace(b"3000", b"9003").replace(b"8080", b"3306"),
                    ),
                    normalize(
                        "opencanary",
                        CANARY.replace(b"3000", b"17001").replace(b"8080", b"6379"),
                    ),
                    normalize("suricata", ids),
                ]
                self.assertEqual(
                    [e["port"] for e in events], expected + [3306, 6379, 8080]
                )
        with patch.dict(os.environ, high, clear=True):
            self.log.write_bytes(COWRIE)
            self.spool.tail("cowrie", self.log)
        with patch.dict(os.environ, dedicated, clear=True):
            spool = Spool(self.path)
            self.addCleanup(spool.db.close)
            with self.log.open("ab") as file:
                file.write(telnet)
            spool.tail("cowrie", self.log)
            self.assertEqual([e["port"] for e in spool.batch()[1]], [2222, 23])

    def test_invalid_or_duplicate_published_ports_stop_startup(self):
        for value in ("0", "65536", "22/tcp", "2223", "6379"):
            with (
                patch.dict(os.environ, {"MP_SSH_PORT": value}, clear=True),
                self.assertRaises(ValueError),
            ):
                Spool(self.path)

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


class PassiveImports(unittest.TestCase):
    stamp = "2025-01-03T00:00:00Z"
    client = "10.40.0.5"

    def check(self, name, data, service, port, domains=None):
        event = normalize(name, json.dumps(data).encode(), canary_domains=domains)
        self.assertIsNotNone(event)
        self.assertNotIn("SECRET", json.dumps(event))
        self.assertTrue(event.pop("id"))
        self.assertEqual(
            event,
            {
                "timestamp": self.stamp,
                "source_ip": self.client,
                "service": service,
                "port": port,
                "kind": "alert",
                "honeypot": name,
            },
        )

    def test_windows_raw_and_enriched_security_exports(self):
        record = {
            "EventID": 4625,
            "TimeCreated": self.stamp,
            "IpAddress": self.client,
            "IpPort": "9876",
            "TargetUserName": "SECRET",
        }
        self.check("windows", record, "ad-login", 0)
        self.check(
            "windows",
            {
                "@timestamp": self.stamp,
                "winlog": {
                    "event_id": "4771",
                    "channel": "Security",
                    "event_data": {
                        "IpAddress": "::ffff:" + self.client,
                        "TargetUserName": "SECRET",
                    },
                },
            },
            "ad-kerberos",
            0,
        )
        self.check(
            "windows",
            {
                "Event": {
                    "System": {
                        "EventID": "4625",
                        "TimeCreated": {"SystemTime": self.stamp},
                    },
                    "EventData": {
                        "Data": [{"Name": "IpAddress", "#text": self.client}]
                    },
                }
            },
            "ad-login",
            0,
        )
        lockout = {
            "EventID": 4740,
            "TimeCreated": self.stamp,
            "CallerComputerName": "SECRET",
        }
        self.assertIsNone(normalize("windows", json.dumps(lockout).encode()))
        self.check(
            "windows", {**lockout, "source": {"ip": self.client}}, "ad-lockout", 0
        )
        for changes in (
            {"EventID": 4624},
            {"IpAddress": "-"},
            {"IpAddress": "host.internal"},
            {"Channel": "System"},
            {"Provider": "Unknown"},
            {"EventData": []},
            {"System": "x"},
        ):
            self.assertIsNone(
                normalize("windows", json.dumps({**record, **changes}).encode())
            )

    def test_dns_exact_configured_names_only(self):
        record = {
            "ts": 1735862400.0,
            "id.orig_h": self.client,
            "query": "SeCrEt.EXAMPLE.ORG.",
            "answers": ["SECRET"],
        }
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(normalize("zeek", json.dumps(record).encode()))
            os.environ["MP_CANARY_DOMAINS"] = (
                "secret.example.org,_ldap._tcp.example.org."
            )
            self.check("zeek", record, "dns-canary", 53)
            self.check(
                "zeek",
                {**record, "query": "_ldap._tcp.EXAMPLE.org", "id.resp_p": 5353},
                "dns-canary",
                5353,
            )
            for query in (
                "example.org",
                "foo.secret.example.org",
                "notsecret.example.org",
                "secret.example.org..",
                "secret.example.org.evil.invalid",
                "Kecret.example.org",
                None,
                [],
            ):
                self.assertIsNone(
                    normalize("zeek", json.dumps({**record, "query": query}).encode())
                )
        for invalid in (
            "",
            "*.example.org",
            "host",
            "a..b",
            "a" * 64 + ".b",
            "a.b,",
            "a.b," * 128 + "x.y",
        ):
            with self.assertRaises(ValueError):
                parse_domains(invalid)

    def test_suricata_discards_payloads_and_non_alerts(self):
        record = {
            "timestamp": "2025-01-03T01:00:00+0100",
            "event_type": "alert",
            "src_ip": self.client,
            "src_port": 4999,
            "dest_ip": "10.12.3.4",
            "alert": {"signature": "SECRET"},
            "payload": "SECRET",
            "http": {"url": "SECRET"},
        }
        self.check("suricata", {**record, "dest_port": 443}, "ids", 443)
        self.check("suricata", record, "ids", 0)
        for changes in (
            {"event_type": "flow"},
            {"event_type": "dns"},
            {"dest_port": 65536},
            {"src_ip": "SECRET"},
        ):
            self.assertIsNone(
                normalize("suricata", json.dumps({**record, **changes}).encode())
            )

    def test_enabled_sources_only_and_no_listener_marker_for_imports(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            tempfile.TemporaryDirectory() as temp,
        ):
            logs, domains = configured_logs()
            self.assertEqual(set(logs), {"cowrie", "opencanary"})
            self.assertFalse(domains)
            path = Path(temp) / "dns.jsonl"
            os.environ["ZEEK_LOG"] = str(path)
            with self.assertRaises(ValueError):
                configured_logs()
            os.environ.update(
                WINDOWS_LOG="",
                MP_CANARY_DOMAINS="secret.example.org",
                MP_LISTENER_HEALTH="1",
            )
            logs, domains = configured_logs()
            self.assertEqual(set(logs), {"cowrie", "opencanary", "zeek"})
            spool = Spool(Path(temp) / "queue.db", canary_domains=domains)
            try:
                imports = {"zeek": logs["zeek"]}
                with self.assertLogs("sensor"):
                    self.assertEqual(spool.poll(imports, 0), ())
                    self.assertEqual(spool.poll(imports, 120), ("zeek",))
                    path.write_bytes(
                        b'{"ts":1735862400,"id.orig_h":"10.40.0.5","query":"SECRET.example.org"}\n'
                    )
                    self.assertEqual(spool.poll(imports, 121), ())
                    self.assertEqual(spool.poll(imports, 300), ())
                self.assertEqual(spool.batch()[1][0]["service"], "dns-canary")
                self.assertNotIn(b"SECRET", (Path(temp) / "queue.db").read_bytes())
            finally:
                spool.db.close()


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
        if isinstance(self.connection, ssl.SSLSocket):
            self.server.proxy_client_certificate = self.connection.getpeercert(
                binary_form=True
            )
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
        cls.key = key

    def server(self, tls=True, verify_mode=ssl.CERT_NONE):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(self.cert, self.key)
            context.load_verify_locations(cafile=self.cert)
            context.verify_mode = verify_mode
            server.socket = context.wrap_socket(server.socket, server_side=True)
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

    def test_mutual_tls_end_to_end_and_no_proxy_client_certificate(self):
        target = self.server(verify_mode=ssl.CERT_REQUIRED)
        url = f"https://127.0.0.1:{target.server_port}"
        proxy = self.server(verify_mode=ssl.CERT_OPTIONAL)
        proxy.target = target.server_address
        proxy_url = f"https://127.0.0.1:{proxy.server_port}"
        for cert, key in ((self.cert, None), (None, self.key)):
            with self.assertRaises(ValueError):
                Hive(url, TOKEN, ca_file=self.cert, client_cert=cert, client_key=key)
        with self.assertRaises(urllib3.exceptions.HTTPError):
            Hive(url, TOKEN, ca_file=self.cert).post([])
        self.assertFalse(target.requests)
        for address in ("", proxy_url):
            hive = Hive(
                url,
                TOKEN,
                address,
                self.cert,
                client_cert=self.cert,
                client_key=self.key,
            )
            self.assertIsNone(hive.post([]))
        self.assertEqual(len(target.requests), 2)
        self.assertIsNone(proxy.proxy_client_certificate)
        self.assertNotIn("Authorization", proxy.requests[0][1])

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
