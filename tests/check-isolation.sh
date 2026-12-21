#!/usr/bin/env bash
# Only local, synthetic sockets. Never contact an external destination.
set -euo pipefail
for service in cowrie opencanary; do
  interpreter=/cowrie/cowrie-env/bin/python3
  if [[ $service == opencanary ]]; then interpreter=/opencanary/.venv/bin/python; fi
  docker exec -i "moneypot-sensor-$service-1" "$interpreter" -I -B - <<'PY'
import os
import socket
from pathlib import Path

assert os.geteuid() != 0
assert not Path("/var/run/docker.sock").exists()
assert not Path("/run/secrets/sensor_token").exists()
status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
assert int(status["CapEff"], 16) == int(status["CapBnd"], 16) == 0
assert int(status["Seccomp"]) == 2 and int(status["NoNewPrivs"]) == 1
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    with socket.socket() as client:
        try:
            client.connect(listener.getsockname())
        except PermissionError:
            pass
        else:
            raise AssertionError("Decoy initiated a TCP connection")
for family, kind in [(socket.AF_INET, socket.SOCK_DGRAM),
                     (socket.AF_INET6, socket.SOCK_STREAM),
                     (socket.AF_UNIX, socket.SOCK_STREAM)]:
    try:
        socket.socket(family, kind)
    except PermissionError:
        pass
    else:
        raise AssertionError("Unexpected socket family/type")
print("Unprivileged decoy, no new outbound sockets")
PY
done
