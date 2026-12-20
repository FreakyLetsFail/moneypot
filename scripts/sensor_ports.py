"""Local Linux installer checks and opt-in OpenSSH migration. Never called by Hive."""

import fcntl
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

CONFIG = Path("/etc/ssh/sshd_config")
DROP = Path("/etc/ssh/sshd_config.d/00-moneypot.conf")
SSHD = "/usr/sbin/sshd"
TAG = "# Managed by Moneypot sensor setup\n"
PROJECT = "moneypot-sensor"


def run(*args, check=True):
    return subprocess.run(
        args, text=True, stdout=subprocess.PIPE, check=check, timeout=30
    ).stdout.strip()


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def mappings(service):
    ids = run(
        "docker",
        "ps",
        "-q",
        "--filter",
        f"label=com.docker.compose.project={PROJECT}",
        "--filter",
        f"label=com.docker.compose.service={service}",
    ).split()
    for cid in ids:
        ports = json.loads(
            run("docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid)
        )
        for bindings in ports.values():
            for binding in bindings or []:
                yield cid, binding["HostIp"], int(binding["HostPort"])


def preflight(ip, ports):
    """Allow reconfiguration of our own published ports, never displace another service."""
    for port in ports:
        try:
            with socket.socket() as sock:
                # An established admin session can outlive sshd's original listener.
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((ip, port))
        except OSError as exc:
            service = "cowrie" if port in (22, 23, 2222, 2223) else "opencanary"
            own = any(
                bound == ip and published == port
                for _, bound, published in mappings(service)
            )
            require(
                own,
                f"{ip}:{port} nicht verfügbar ({exc}). Belegung prüfen, ggf. --profile high verwenden.",
            )


def listeners(*options):
    output = run(SSHD, "-T", *options)
    return {
        line.split()[1]
        for line in output.splitlines()
        if line.startswith("listenaddress ")
    }


def check_listener(endpoint, *, exclusive=False):
    for _ in range(40):
        lines = run("ss", "-Hltnp").splitlines()
        actual = {line.split()[3] for line in lines if '"sshd"' in line}
        if endpoint in actual and (not exclusive or actual == {endpoint}):
            return
        time.sleep(0.25)
    raise SystemExit(f"Kein OpenSSH-Listener auf {endpoint}.")


def connected_pids(target):
    owners = set()
    for line in run("ss", "-Htnp", "state", "established").splitlines():
        # With an explicit state filter ss omits the state column.
        if line.split()[2] == target:
            owners.update(
                int(pid) for pid in re.findall(r'"sshd(?:-session)?",pid=(\d+),', line)
            )
    return owners


def verify_session(folder):
    """Only accept confirmation under an authenticated sshd on the requested socket."""
    target = (folder / "target").read_text()
    pid = os.getppid()
    ancestors = set()
    while pid > 1:
        ancestors.add(pid)
        pid = int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[1])
    previous = set(json.loads((folder / "existing").read_text()))
    if ancestors & (connected_pids(target) - previous):
        (folder / "verified").touch()
        print("Verwaltungszugang bestätigt. Diese Sitzung offen lassen.")
        return
    raise SystemExit(f"Bitte über eine neue SSH-Verbindung zu {target} bestätigen.")


def write_drop(addresses):
    candidate = DROP.with_suffix(".tmp-" + os.urandom(8).hex())
    with candidate.open("x") as stream:
        stream.write(
            TAG + "".join(f"ListenAddress {addr}\n" for addr in sorted(addresses))
        )
    candidate.replace(DROP)
    run(SSHD, "-t")
    require(listeners() == addresses, "OpenSSH übernimmt die Adressen nicht exakt.")


def reload_ssh(folder):
    run("systemctl", "reload", (folder / "service").read_text())


def finish(folder, commit=False):
    with (folder / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        pending = folder / "pending"
        if not pending.exists():
            require(not commit, "SSH-Rücknahme bereits ausgelöst.")
            return
        if commit:
            check_listener((folder / "target").read_text(), exclusive=True)
            pending.rename(folder / "committed")
            run("systemctl", "stop", folder.name + ".timer", check=False)
            return
        if (folder / "starting").exists():
            # Never reload the old wildcard listener while Cowrie still owns port 22.
            ids = {cid for cid, _, port in mappings("cowrie") if port == 22}
            if ids:
                run("docker", "stop", "-t", "5", *sorted(ids))
        if DROP.exists():
            require(
                DROP.read_text().startswith(TAG),
                "SSH-Datei fremd geändert. Konsole prüfen.",
            )
            DROP.unlink()
        run(SSHD, "-t")
        reload_ssh(folder)
        check_listener("0.0.0.0:22")
        pending.rename(folder / "reverted")
        print("Ursprüngliche SSH-Konfiguration wieder aktiviert.", file=sys.stderr)


def migrate(folder, ip, management, port):
    target = f"{management}:{port}"
    require(
        sys.stdin.isatty(), "SSH-Umstellung nur interaktiv an der Konsole oder per SSH."
    )
    for name in ("ssh.socket", "sshd.socket"):
        require(
            run("systemctl", "is-active", name, check=False) == "inactive"
            and run("systemctl", "is-enabled", name, check=False)
            not in ("enabled", "enabled-runtime", "generated"),
            f"{name} aktiv oder eingerichtet. SSH separat konfigurieren oder --profile high nutzen.",
        )
    service = next(
        (
            name
            for name in ("ssh.service", "sshd.service")
            if run("systemctl", "is-active", name, check=False) == "active"
        ),
        None,
    )
    require(service, "Kein aktiver OpenSSH-Systemdienst.")
    require(
        DROP.parent.is_dir() and not os.path.lexists(DROP),
        "SSH-Drop-in nicht verfügbar oder bereits eingerichtet. --move-ssh nur einmal verwenden.",
    )
    run(SSHD, "-t")
    old = listeners()
    require(
        old and old <= {"0.0.0.0:22", "[::]:22"} and "0.0.0.0:22" in old,
        "Nur die Standardbindung auf Port 22 ist automatisch umstellbar.",
    )
    require(
        listeners("-o", "ListenAddress=" + target) == {target},
        "Individuelle SSH-Listener bitte manuell einrichten.",
    )
    check_listener("0.0.0.0:22")
    if port != 22:
        preflight(management, [port])
    print(
        f"SSH wird auf {target} begrenzt. Alle anderen SSH-Listener entfallen, auch IPv6."
    )
    print("Zugriff aus dem Verwaltungsnetz, Konsolenzugang und Firewall vorab prüfen.")
    require(input("Mit Rücknahme-Timer vorbereiten? [JA] ") == "JA", "Abgebrochen.")
    folder.mkdir(mode=0o700)
    shutil.copy2(CONFIG, folder / "sshd_config")
    shutil.copytree(DROP.parent, folder / "sshd_config.d", symlinks=True)
    helper = folder / "sensor_ports.py"
    shutil.copyfile(__file__, helper)
    (folder / "target").write_text(target)
    (folder / "service").write_text(service)
    (folder / "existing").write_text(json.dumps(sorted(connected_pids(target))))
    run(
        "systemd-run",
        "--on-active=8min",
        "--timer-property=AccuracySec=1s",
        "--unit=" + folder.name,
        sys.executable,
        "-I",
        str(helper),
        "rollback",
        str(folder),
    )
    (folder / "pending").touch()
    if port != 22:
        write_drop(old | {target})
        reload_ssh(folder)
        check_listener(target)
    print(
        f"Innerhalb von 4 Minuten in einem zweiten Terminal anmelden und bestätigen:\n"
        f"  ssh -S none -p {port} ADMIN@{management}\n"
        f"  sudo python3 -I {helper} confirm {folder}",
        flush=True,
    )
    for _ in range(240):
        if (folder / "verified").exists():
            break
        time.sleep(1)
    else:
        raise SystemExit("Keine bestätigte zweite Anmeldung.")
    with (folder / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        require((folder / "pending").exists(), "SSH-Rücknahme bereits ausgelöst.")
        write_drop({target})
        reload_ssh(folder)
        check_listener(target, exclusive=True)
        preflight(ip, [22])
        (folder / "starting").touch()
    print(f"SSH bestätigt. Sicherung in {folder}")


if __name__ == "__main__":
    os.umask(0o077)
    action, *args = sys.argv[1:]
    if action == "check":
        preflight(args[0], list(map(int, args[1:])))
    elif action == "move":
        migrate(Path(args[0]), args[1], args[2], int(args[3]))
    elif action == "confirm":
        verify_session(Path(args[0]))
    elif action in ("commit", "rollback"):
        finish(Path(args[0]), commit=action == "commit")
    else:
        raise SystemExit("Unbekannte Aktion.")
