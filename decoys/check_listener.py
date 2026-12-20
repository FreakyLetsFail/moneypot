"""Check Linux TCP listeners without creating honeypot events."""

import os
import stat
import sys
from pathlib import Path

target, *ports = sys.argv[1:]
listening = set()
for filename in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
    if filename.exists():
        for row in filename.read_text().splitlines()[1:]:
            fields = row.split()
            if fields[3] == "0A":  # TCP_LISTEN
                listening.add(int(fields[1].split(":")[1], 16))

if not Path(target).is_file() or not os.access(target, os.W_OK):
    raise SystemExit("Metadata output unavailable")
if not set(map(int, ports)) <= listening:
    raise SystemExit("Missing decoy listener")

# Freshness marker for the isolated forwarder. Do not follow links or open FIFOs.
marker = Path(target).parent / ".listener-ok"
fd = os.open(marker, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o640)
try:
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        raise SystemExit("Invalid marker")
    os.utime(fd)
finally:
    os.close(fd)
