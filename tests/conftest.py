"""Tests must not use a developer's real external services."""

import os
import pytest


@pytest.fixture(autouse=True)
def isolated_config(monkeypatch, tmp_path):
    for name in list(os.environ):
        if name.startswith("MP_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("MP_DB", str(tmp_path / "hive.sqlite"))
