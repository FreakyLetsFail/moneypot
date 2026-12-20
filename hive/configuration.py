"""Non-secret Hive policy and local deployment plans. No connections or commands."""

import os
import re
from ipaddress import ip_address, ip_network
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .internal import DEFAULT_NETWORKS, Policy


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Zone(StrictModel):
    name: str = Field(min_length=1, max_length=50)
    site: str = Field(min_length=1, max_length=50)
    networks: str = Field(max_length=1024)
    egress: str = Field(max_length=1024)
    proxy: str = Field(default="", max_length=280)
    private_ca: bool = False
    sensors: list[str] = Field(default_factory=list, max_length=200)
    windows: bool = False
    suricata: bool = False
    domains: str = Field(default="", max_length=1024)


class Configuration(StrictModel):
    revision: int = Field(default=0, ge=0)
    placement: Literal["internal", "cloud"] = "internal"
    dashboard: str = Field(default="", max_length=253)
    receiver: str = Field(default="", max_length=253)
    receiver_port: int = Field(default=443, ge=1, le=65535)
    management: str = Field(default="", max_length=1024)
    certificates: Literal["auto", "existing"] = "auto"
    mtls: bool = False
    networks: str = Field(max_length=4096)
    scanners: str = Field(max_length=4096)
    retention: int = Field(ge=1, le=3650)
    zones: list[Zone] = Field(default_factory=list, max_length=100)
    paused: list[Literal["teams", "push", "email", "ai"]] = Field(
        default_factory=list, max_length=4
    )

    def policy(self):
        return Policy(
            ",".join([self.networks, *(z.networks for z in self.zones)]), self.scanners
        )

    def validate_plan(self, db):
        def require(condition, detail):
            if not condition:
                raise HTTPException(422, detail)

        def address_list(raw, title, *, single=False, optional=False, edge=False):
            parts = []
            for part in raw.split(","):
                part = part.strip()
                if not part and not raw.strip() and optional:
                    return ""
                try:
                    value = ip_address(part) if single else ip_network(part)
                except ValueError:
                    raise HTTPException(
                        422,
                        f"{title} prüfen. Gültige IPs bzw. Netzadressen mit Präfix verwenden.",
                    )
                require(
                    "%" not in part
                    and not value.is_multicast
                    and (single or value.prefixlen > 0)
                    and (
                        not edge or value.prefixlen >= (8 if value.version == 4 else 32)
                    ),
                    f"{title} enthält einen ungültigen oder zu großen Bereich.",
                )
                parts.append(str(value))
            return ",".join(dict.fromkeys(parts))

        require(
            self.receiver_port == 443
            or (self.receiver_port >= 1024 and self.receiver_port not in (2019, 8421)),
            "Empfängerport 443 oder 1024 bis 65535 wählen. 2019 und 8421 sind reserviert.",
        )
        for host in (self.dashboard, self.receiver):
            require(
                not host or domain(host),
                "Hostnamen ohne https://, Port und Pfad angeben.",
            )
        require(
            not self.dashboard or self.dashboard.lower() != self.receiver.lower(),
            "Dashboard und Empfang brauchen verschiedene Hostnamen.",
        )
        self.management = address_list(
            self.management, "Verwaltungsnetz", optional=True, edge=True
        )
        self.networks = address_list(self.networks, "Interne Netze")
        self.scanners = address_list(
            self.scanners, "Prüfgeräte", single=True, optional=True
        )
        existing = {r[0] for r in db.execute("SELECT id FROM sensors")}
        used = set()
        names = set()
        for z in self.zones:
            for field in (z.site, z.name):
                require(
                    re.fullmatch(r"[\w .()/-]+", field) and field.strip(),
                    "Standort und Zone dürfen Buchstaben, Ziffern, Leerzeichen und ._()/- enthalten.",
                )
            key = (z.site.strip().casefold(), z.name.strip().casefold())
            require(key not in names, "Doppelter Zonenname am selben Standort.")
            names.add(key)
            z.networks = address_list(z.networks, f"{z.name} · Netze")
            z.egress = address_list(
                z.egress, f"{z.name} · Ausgangsadressen", optional=True, edge=True
            )
            for sid in z.sensors:
                require(
                    sid in existing and sid not in used,
                    "Jeden registrierten Sensor nur einer Zone zuweisen.",
                )
                used.add(sid)
            if z.proxy:
                m = re.fullmatch(
                    r"https?://([a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\]):([1-9][0-9]{0,4})",
                    z.proxy,
                )
                require(
                    m and int(m[2]) <= 65535 and valid_proxy_host(m[1]),
                    "Proxy als https://host:port oder http://host:port ohne Zugangsdaten eintragen.",
                )
            if z.domains:
                labels = [v.strip().lower() for v in z.domains.split(",")]
                require(
                    len(labels) <= 128 and all(domain(v) for v in labels),
                    "DNS-Köder als vollständige Hostnamen ohne Wildcards eintragen.",
                )
                z.domains = ",".join(dict.fromkeys(labels))
        require(
            len(self.model_dump_json().encode()) <= 120000, "Konfiguration zu groß."
        )
        return self


def domain(value):
    return (
        len(value) <= 253
        and "." in value
        and not value.split(".")[-1].isdigit()
        and all(
            re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
            for label in value.split(".")
        )
    )


def valid_proxy_host(value):
    if domain(value):
        return True
    try:
        addr = ip_address(value.strip("[]"))
        return (addr.version == 6) == value.startswith("[")
    except ValueError:
        return False


def load(db):
    row = db.execute("SELECT config FROM configuration WHERE id=1").fetchone()
    if row:
        return Configuration.model_validate_json(row[0])
    return Configuration(
        networks=os.getenv("MP_INTERNAL_CIDRS", DEFAULT_NETWORKS),
        scanners=os.getenv("MP_SCANNERS", ""),
        retention=int(os.getenv("MP_RETENTION_DAYS", "30")),
    )


def store(db, plan):
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    old = load(db)
    if old.revision != plan.revision:
        raise HTTPException(
            409, "Inzwischen geändert. Einstellungen neu laden und erneut prüfen."
        )
    plan.validate_plan(db)
    # Check round-trip validation again after IP normalization.
    try:
        Configuration.model_validate_json(plan.model_dump_json())
    except ValidationError:
        raise HTTPException(422, "Adressliste zu lang.")
    changed = [
        key
        for key in old.model_fields_set | plan.model_fields_set
        if getattr(old, key) != getattr(plan, key)
    ]
    plan.revision += 1
    db.execute(
        "INSERT OR REPLACE INTO configuration VALUES(1,?)", (plan.model_dump_json(),)
    )
    return ", ".join(sorted(changed)) or "Version"


def caddyfile(plan):
    """Render only validated data. Omit the export until both ACLs are explicit."""
    if not (
        plan.receiver
        and plan.dashboard
        and plan.management
        and plan.zones
        and all(z.egress for z in plan.zones)
    ):
        return None
    egress = " ".join(dict.fromkeys(n for z in plan.zones for n in z.egress.split(",")))

    def tls(host, client):
        pair = ""
        if plan.certificates == "existing":
            pair = f" /etc/caddy/tls/{host}.crt /etc/caddy/tls/{host}.key"
        if client:
            return f"""    tls{pair} {{
        client_auth {{
            mode require_and_verify
            trust_pool file {{
                pem_file /etc/caddy/tls/sensor-ca.pem
            }}
        }}
    }}
"""
        return f"    tls{pair}\n" if pair else ""

    endpoint = plan.receiver
    if plan.receiver_port != 443:
        endpoint = f"https://{plan.receiver}:{plan.receiver_port}"
    return f"""{endpoint} {{
{tls(plan.receiver, plan.mtls)}    @ingest {{
        remote_ip {egress}
        method POST
        path /api/v1/events
    }}
    handle @ingest {{
        request_body {{
            max_size 128KiB
        }}
        reverse_proxy 127.0.0.1:8421
    }}
    handle {{
        respond 404
    }}
}}

{plan.dashboard} {{
{tls(plan.dashboard, False)}    @admin {{
        remote_ip {plan.management.replace(",", " ")}
        not path /api/v1/events*
    }}
    handle @admin {{
        reverse_proxy 127.0.0.1:8421 {{
            header_up X-Moneypot-Dashboard 1
        }}
    }}
    handle {{
        respond 403
    }}
}}
"""


def demo_plan(db):
    sites = [
        ("Berlin", "Büronetz", "https://proxy.berlin.example.org:8443", "192.0.2.10"),
        ("Berlin", "Server-DMZ", "https://proxy.dmz.example.org:8443", "192.0.2.20"),
        ("Hamburg", "Logistik", "", "198.51.100.30"),
        ("Hamburg", "VPN-Zone", "", "198.51.100.40"),
        ("München", "Labor-DMZ", "https://proxy.lab.example.org:3128", "203.0.113.50"),
    ]
    plan = load(db)
    plan.placement = "cloud"
    plan.dashboard = "hive.example.org"
    plan.receiver = "ingest.example.org"
    plan.management = "10.42.99.0/24"
    plan.mtls = True
    plan.zones = [
        Zone(
            site=site,
            name=name,
            networks=f"10.42.{(i + 1) * 10}.0/24",
            egress=egress,
            proxy=proxy,
            private_ca=bool(proxy),
            sensors=[str(i)],
            windows=i == 0,
            domains="archiv.example.org" if i == 1 else "",
            suricata=i == 3,
        )
        for i, (site, name, proxy, egress) in enumerate(sites)
    ]
    store(db, plan)
