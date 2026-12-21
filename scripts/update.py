"""Opt-in local image updates. No host commands, Compose or secrets from the release."""

import argparse
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlparse

REPO = "FreakyLetsFail/moneypot"
CHANNEL = f"https://github.com/{REPO}/releases/latest/download"
IDENTITY = f"https://github.com/{REPO}/.github/workflows/release.yml@refs/heads/main"
COMPONENTS = {
    "hive": ("hive",),
    "sensor": ("sensor", "cowrie", "opencanary"),
}
BUILDS = {
    "hive": (".", "Dockerfile"),
    "sensor": ("sensor", "sensor/Dockerfile"),
    "opencanary": ("decoys", "decoys/open-runtime/Dockerfile"),
    "cowrie": ("decoys", "decoys/cowrie-runtime/Dockerfile"),
}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*command, timeout=90, output=False):
    # Never print the resolved Compose configuration (may contain private settings).
    result = subprocess.run(
        command,
        timeout=timeout,
        check=True,
        text=True,
        stdout=subprocess.PIPE if output else None,
    )
    if output:
        return result.stdout.strip()


def save(path, data):
    temporary = path.with_suffix(".writing")
    with temporary.open("w") as stream:
        json.dump(data, stream)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def unpack(archive, target):
    """Treat even signed tar entries as untrusted paths. Never extract links or modes."""
    size = 0
    with tarfile.open(archive, "r:gz") as package:
        for index, member in enumerate(package):
            name = Path(member.name)
            size += member.size
            require(index < 2000 and 0 <= size <= 32 * 1024**2, "Release too large")
            require(
                name.parts
                and not name.is_absolute()
                and ".." not in name.parts
                and name.parts[0]
                in {
                    "web",
                    "hive",
                    "sensor",
                    "decoys",
                    "LICENSE",
                    "Dockerfile",
                    ".dockerignore",
                    "release.json",
                },
                "Unexpected release path",
            )
            if member.isdir():
                continue
            require(
                member.isfile() and not member.issparse(), "Unexpected release entry"
            )
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with package.extractfile(member) as source, path.open("xb") as dest:
                shutil.copyfileobj(source, dest)
            path.chmod(0o644)
    info = json.loads((target / "release.json").read_text())
    require(
        set(info) == {"format", "serial", "commit"}
        and info["format"] == 1
        and type(info["serial"]) is int
        and info["serial"] > 0
        and re.fullmatch("[0-9a-f]{40}", info["commit"]),
        "Invalid release metadata",
    )
    return info


def fetch(work):
    base = os.getenv("MP_UPDATE_URL", CHANNEL).rstrip("/")
    url = urlparse(base)
    require(
        url.scheme == "https"
        and url.hostname
        and not url.username
        and not url.query
        and not url.fragment,
        "HTTPS update URL required",
    )
    archive, bundle = work / "moneypot.tar.gz", work / "moneypot.jsonl"
    for path in (archive, bundle):
        run(
            "curl",
            "-q",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "5",
            "--connect-timeout",
            "10",
            "--max-time",
            "120",
            "--max-filesize",
            "16777216",
            "--output",
            str(path),
            f"{base}/{path.name}",
            timeout=130,
        )
    verify = [
        "gh",
        "attestation",
        "verify",
        str(archive),
        "--bundle",
        str(bundle),
        "--repo",
        REPO,
        "--cert-identity",
        IDENTITY,
        "--source-ref",
        "refs/heads/main",
        "--deny-self-hosted-runners",
    ]
    run(*verify)
    info = unpack(archive, work / "src")
    run(*verify, "--source-digest", info["commit"])
    return info


def snapshot(role, state):
    """Freeze local deployment settings. No remote Compose definitions are accepted."""
    args = ["docker", "compose"]
    if role == "sensor":
        args += [
            "--env-file",
            "/etc/moneypot-sensor/sensor.env",
            "-f",
            "sensor.compose.yaml",
        ]
    plan = json.loads(run(*args, "config", "--format", "json", output=True))
    expected = "moneypot-sensor" if role == "sensor" else "moneypot"
    require(
        plan["name"] == expected and set(plan["services"]) == set(COMPONENTS[role]),
        "Unexpected Compose project",
    )
    for name, service in plan["services"].items():
        require(
            service.get("read_only")
            and "ALL" in service.get("cap_drop", [])
            and not service.get("privileged")
            and "healthcheck" in service,
            "Install current hardened services first",
        )
        if name in ("cowrie", "opencanary"):
            require(
                "seccomp=./decoys/seccomp.json" in service["security_opt"],
                "Missing seccomp",
            )
        service.pop("build", None)
    if role == "sensor":
        (state / "decoys").mkdir(exist_ok=True)
        shutil.copyfile("decoys/seccomp.json", state / "decoys/seccomp.json")
    return plan


def live(plan):
    result = {}
    for service in plan["services"]:
        ids = run(
            "docker",
            "ps",
            "-q",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={plan['name']}",
            "--filter",
            f"label=com.docker.compose.service={service}",
            output=True,
        ).split()
        require(len(ids) == 1, f"Expected one running {service} container")
        status = run(
            "docker",
            "inspect",
            "-f",
            "{{.State.Health.Status}} {{.Image}}",
            ids[0],
            output=True,
        ).split()
        require(status[0] == "healthy", f"{service} is not healthy")
        result[service] = [ids[0], status[1]]
    return result


def build(source, serial, names):
    images = {}
    for name in names:
        context, dockerfile = BUILDS[name]
        tag = f"moneypot-managed/{name}:r{serial}"
        run(
            "docker",
            "build",
            "--pull",
            "-t",
            tag,
            "-f",
            str(source / dockerfile),
            str(source / context),
            timeout=1200,
        )
        images[name] = tag
    return images


def deploy(state, plan, images):
    # Compose interpolates dollars a second time when reading its own JSON export.
    deployment = json.loads(json.dumps(plan))
    for name, service in deployment["services"].items():
        service["image"] = images[name]
    path = state / "deployment.json"
    path.write_text(json.dumps(deployment).replace("$", "$$"))
    run(
        "docker",
        "compose",
        "--env-file",
        "/dev/null",
        "-f",
        str(path),
        "up",
        "-d",
        "--no-build",
        "--pull",
        "never",
        "--wait",
        "--wait-timeout",
        "120",
        timeout=240,
    )
    return live(plan)


def restore(state, saved):
    print("Restoring previous local images.", flush=True)
    saved["live"] = deploy(state, saved["plan"], saved["previous"])
    save(state / "active.json", saved)
    (state / "pending.json").unlink(missing_ok=True)


def apply(state, saved, info, source, check=False):
    serial = info["serial"]
    require(serial >= saved["serial"], "Refusing an older release")
    if serial == saved["serial"]:
        require(info["commit"] == saved["commit"], "Release identifier reused")
        print("Already current.")
        return
    print(f"Verified update {serial}, {info['commit']}", flush=True)
    if check:
        return
    plan = saved["plan"]
    require(live(plan) == saved["live"], "Local deployment changed. Register again.")
    images = build(source, serial, plan["services"])
    require(live(plan) == saved["live"], "Deployment changed while building.")
    if "hive" in saved["live"]:
        # Online backup inside the existing volume, bounded to one prior snapshot.
        run(
            "docker",
            "exec",
            saved["live"]["hive"][0],
            "python",
            "-I",
            "-c",
            "import os,sqlite3; os.umask(0o077); "
            "src=sqlite3.connect('file:/data/hive.sqlite?mode=ro', uri=True); "
            "dst=sqlite3.connect('/data/pre-update.tmp'); src.backup(dst); "
            "dst.close(); src.close(); os.replace('/data/pre-update.tmp','/data/pre-update.sqlite')",
            timeout=300,
        )
    previous = {}
    for name, (_, digest) in saved["live"].items():
        previous[name] = f"moneypot-managed/{name}:previous"
        run("docker", "tag", digest, previous[name])
    saved["previous"] = previous
    save(state / "pending.json", saved)
    try:
        running = deploy(state, plan, images)
        save(state / "active.json", {**saved, **info, "live": running})
        (state / "pending.json").unlink()
    except BaseException:
        restore(state, saved)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=COMPONENTS)
    parser.add_argument("action", choices=("register", "check", "apply", "recover"))
    args = parser.parse_args()
    require(os.geteuid() == 0 and sys.platform == "linux", "Linux root required")
    os.umask(0o077)
    state = Path("/var/lib/moneypot-updates") / args.role
    state.mkdir(parents=True, exist_ok=True)
    with ExitStack() as stack:
        lock = stack.enter_context((state / "lock").open("a"))
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.role == "sensor":
            setup = stack.enter_context(open("/etc/moneypot-sensor/setup.lock", "r"))
            fcntl.flock(setup, fcntl.LOCK_EX | fcntl.LOCK_NB)
        active = state / "active.json"
        pending = state / "pending.json"
        if pending.exists():
            require(
                args.action in ("recover", "apply"),
                "Incomplete update, run recover first",
            )
            restore(state, json.loads(pending.read_text()))
            return
        if args.action == "recover":
            return
        if args.action == "register":
            plan = snapshot(args.role, state)
            prior = json.loads(active.read_text()) if active.exists() else {}
            save(
                active,
                {
                    "plan": plan,
                    "live": live(plan),
                    "serial": prior.get("serial", 0),
                    "commit": prior.get("commit", ""),
                },
            )
            return
        saved = json.loads(active.read_text())
        with tempfile.TemporaryDirectory(dir=state) as directory:
            work = Path(directory)
            info = fetch(work)
            apply(state, saved, info, work / "src", check=args.action == "check")


if __name__ == "__main__":
    main()
