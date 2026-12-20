"""Correlate activity on decoys only. No probes or lookups against the network."""

import os
from collections import Counter, deque
from ipaddress import ip_address, ip_network
from itertools import groupby

DEFAULT_NETWORKS = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"
WINDOW_SECONDS = 600
STRONG = {"command", "download", "alert"}


def addresses(raw, parser):
    return tuple(parser(v.strip()) for v in raw.split(",") if v.strip())


class Policy:
    def __init__(self, networks=None, scanners=None):
        self.networks = addresses(
            os.getenv("MP_INTERNAL_CIDRS", DEFAULT_NETWORKS)
            if networks is None
            else networks,
            ip_network,
        )
        self.scanners = frozenset(
            addresses(
                os.getenv("MP_SCANNERS", "") if scanners is None else scanners,
                ip_address,
            )
        )
        if not self.networks:
            raise ValueError("MP_INTERNAL_CIDRS darf nicht leer sein.")

    def internal(self, ip):
        return not (
            ip.is_multicast
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_unspecified
            or "%" in str(ip)
        ) and any(ip in net for net in self.networks)


def summarize(rows, policy, iso):
    """Use event time, including late arrivals. Keep the strongest window per source."""
    findings = []
    scanner_count = 0
    for source, events in groupby(rows, lambda r: r["source_ip"]):
        ip = ip_address(source)
        if not policy.internal(ip):
            continue
        scanner = ip in policy.scanners
        scanner_count += int(scanner)
        window = deque()
        counts = [Counter(), Counter(), Counter()]
        best = None
        total = 0
        for row in events:
            total += 1
            stamp = row["stamp"]
            while window and stamp - window[0]["stamp"] > WINDOW_SECONDS:
                old = window.popleft()
                for counter, key in zip(counts, ("sensor", "service", "kind")):
                    counter[old[key]] -= 1
                    if counter[old[key]] == 0:
                        del counter[old[key]]
            window.append(row)
            for counter, key in zip(counts, ("sensor", "service", "kind")):
                counter[row[key]] += 1
            sensors, services, kinds = counts
            # A scanner label explains discovery traffic, never commands or logins.
            if row["kind"] in STRONG:
                level, reason = 3, row["kind"]
            elif kinds["login"] >= 3:
                level, reason = 3, "repeated"
            elif len(sensors) >= 2 and not scanner:
                level, reason = 3, "spread"
            elif len(services) >= 3 and not scanner:
                level, reason = 2, "services"
            elif row["kind"] == "login":
                level, reason = 2, "login"
            elif scanner:
                level, reason = 0, "scanner"
            else:
                level, reason = 1, "contact"
            if best is None or level >= best["level"]:
                best = dict(
                    ip=source,
                    scanner=scanner,
                    level=level,
                    reason=reason,
                    start=iso(window[0]["stamp"]),
                    end=iso(stamp),
                    count=len(window),
                    sensors=sorted(sensors),
                    services=sorted(services),
                    logins=kinds["login"],
                )
        if best and best["level"]:
            best["total"] = total
            best["last"] = iso(stamp)
            findings.append(best)
    findings.sort(key=lambda f: (f["level"], f["end"]), reverse=True)
    return dict(
        items=findings[:200],
        count=len(findings),
        scanners=scanner_count,
        urgent=sum(f["level"] == 3 for f in findings),
    )
