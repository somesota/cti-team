"""Every test gets its own session registry and starts outside a session (`cti-team session`)."""

import pytest


@pytest.fixture(autouse=True)
def own_session_registry(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("CTI_TEAM_SESSION", raising=False)
