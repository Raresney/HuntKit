"""Shared God Mode fixtures: an isolated config home for every test."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _godmode_isolation(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTKIT_CONFIG_HOME", str(tmp_path / "cfg-default"))
