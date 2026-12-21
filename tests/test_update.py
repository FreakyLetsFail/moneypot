"""Offline negative and recovery tests. Never contact Docker or the network."""

import io
import json
import tarfile
from unittest.mock import Mock

import pytest

from scripts import check_dependencies, update

INFO = {"format": 1, "serial": 20, "commit": "a" * 40}


def archive(tmp_path, name="hive/app.py", kind=tarfile.REGTYPE, info=INFO):
    path = tmp_path / "moneypot.tar.gz"
    with tarfile.open(path, "w:gz") as package:
        for filename, data in [
            ("release.json", json.dumps(info).encode()),
            (name, b""),
        ]:
            entry = tarfile.TarInfo(filename)
            entry.size = len(data)
            if filename == name:
                entry.type = kind
            package.addfile(entry, io.BytesIO(data))
    return path


def test_dependency_policy():
    check_dependencies.check()


@pytest.mark.parametrize(
    "name,kind",
    [
        ("../escape", tarfile.REGTYPE),
        ("/etc/invalid", tarfile.REGTYPE),
        ("web/symlink", tarfile.SYMTYPE),
        ("sensor/link", tarfile.LNKTYPE),
        ("compose.yaml", tarfile.REGTYPE),
        ("hive/pipe", tarfile.FIFOTYPE),
    ],
)
def test_untrusted_archive(tmp_path, name, kind):
    with pytest.raises(RuntimeError):
        update.unpack(archive(tmp_path, name, kind), tmp_path / "src")


def test_metadata_cannot_supply_compose(tmp_path):
    with pytest.raises(RuntimeError, match="Invalid release"):
        update.unpack(archive(tmp_path, info={**INFO, "plan": {}}), tmp_path / "src")


def test_verification_before_extraction_and_pinned_identity(monkeypatch, tmp_path):
    archive(tmp_path)
    run = Mock(side_effect=[None, None, RuntimeError("signature rejected")])
    monkeypatch.setattr(update, "run", run)
    with pytest.raises(RuntimeError, match="signature rejected"):
        update.fetch(tmp_path)
    assert not (tmp_path / "src").exists()
    run.side_effect = None
    assert update.fetch(tmp_path) == INFO
    verify = run.call_args.args
    assert verify[0:3] == ("gh", "attestation", "verify")
    assert verify[verify.index("--cert-identity") + 1] == update.IDENTITY
    assert verify[verify.index("--source-digest") + 1] == INFO["commit"]
    assert "--deny-self-hosted-runners" in verify


def test_insecure_mirror(monkeypatch, tmp_path):
    monkeypatch.setenv("MP_UPDATE_URL", "http://updates.example.org")
    with pytest.raises(RuntimeError, match="HTTPS"):
        update.fetch(tmp_path)


def test_downgrade_and_changed_local_state(monkeypatch, tmp_path):
    saved = {"serial": 20, "commit": INFO["commit"], "plan": {}, "live": {}}
    monkeypatch.setattr(update, "live", lambda _: {"other": True})
    build = Mock()
    monkeypatch.setattr(update, "build", build)
    for info in (
        {"serial": 19},
        {"serial": 20, "commit": "b" * 40},
        {**INFO, "serial": 21},
    ):
        with pytest.raises(RuntimeError):
            update.apply(tmp_path, saved, info, tmp_path)
    update.apply(tmp_path, saved, INFO, tmp_path)
    update.apply(tmp_path, saved, {**INFO, "serial": 21}, tmp_path, check=True)
    build.assert_not_called()


@pytest.mark.parametrize("failure", ["build", "deploy", "recovery", None])
def test_rollback(monkeypatch, tmp_path, failure):
    old = {"sensor": ["old-container", "sha256:abc"]}
    new = {"sensor": ["new-container", "sha256:def"]}
    saved = {"serial": 10, "plan": {"services": {"sensor": {}}}, "live": old}
    active = tmp_path / "active.json"
    pending = tmp_path / "pending.json"
    update.save(active, saved)
    monkeypatch.setattr(update, "live", lambda _: old)
    monkeypatch.setattr(update, "run", Mock())
    failed = RuntimeError("test failure")
    monkeypatch.setattr(
        update,
        "build",
        Mock(
            return_value={"sensor": "new"},
            side_effect=failed if failure == "build" else None,
        ),
    )
    deploy = Mock(
        side_effect=[
            failed if failure else new,
            failed if failure == "recovery" else old,
        ]
    )
    monkeypatch.setattr(update, "deploy", deploy)
    if failure:
        with pytest.raises(RuntimeError, match="test failure"):
            update.apply(tmp_path, saved, INFO, tmp_path)
    else:
        update.apply(tmp_path, saved, INFO, tmp_path)
    current = json.loads(active.read_text())
    assert current["live"] == (old if failure else new)
    assert current["serial"] == (10 if failure else 20)
    assert pending.exists() == (failure == "recovery")
    if failure in ("deploy", "recovery"):
        assert deploy.call_args.args[2] == {
            "sensor": "moneypot-managed/sensor:previous"
        }
    if failure == "build":
        deploy.assert_not_called()
