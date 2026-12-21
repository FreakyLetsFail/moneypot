"""Static checks which run before installing or executing project dependencies."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def require(ok, label):
    if not ok:
        raise SystemExit(f"Dependency policy rejected {label}")


def check(root=ROOT):
    for service in ("hive", "sensor", "decoys/open-runtime"):
        path = root / service / "requirements.txt"
        entries = path.read_text().replace("\\\n", " ").splitlines()
        for line in entries:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            require(
                re.fullmatch(
                    r"[A-Za-z0-9._-]+==[A-Za-z0-9.+!_-]+(?:\s+--hash=sha256:[a-f0-9]{64})+\s*",
                    line,
                ),
                f"{service} lock",
            )
    packages = json.loads((root / "web/package-lock.json").read_text())["packages"]
    for name, entry in packages.items():
        # npm inBundle entries ship inside the hash-checked parent archive.
        if entry.get("inBundle") and not entry.get("resolved"):
            parent = name.rsplit("/node_modules/", 1)[0]
            require(
                parent != name
                and packages[parent].get("integrity", "").startswith("sha512-"),
                name,
            )
            continue
        if name:
            require(
                entry.get("resolved", "").startswith("https://registry.npmjs.org/")
                and entry.get("integrity", "").startswith("sha512-"),
                name,
            )
    for path in (
        root / "Dockerfile",
        root / "sensor/Dockerfile",
        root / "decoys/cowrie-runtime/Dockerfile",
        root / "decoys/open-runtime/Dockerfile",
        root / "sensor.compose.yaml",
    ):
        for ref in re.findall(
            r"^\s*(?:FROM|image:)\s+(\S+)", path.read_text(), re.M | re.I
        ):
            require(re.fullmatch(r".+@sha256:[0-9a-f]{64}", ref), path)
    for path in (root / ".github/workflows").glob("*.yml"):
        for ref in re.findall(r"\buses:\s*(\S+)", path.read_text()):
            require(re.fullmatch(r"[a-zA-Z0-9_./-]+@[0-9a-f]{40}", ref), path)


if __name__ == "__main__":
    check()
