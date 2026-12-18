"""`cti-team session`: each session claims its own addresses, containers and open samples."""

import argparse
import json
import os
from pathlib import Path

import pytest

from cti_team import ghidra, init, repythonnet, sample, session
from cti_team._lib import containers, sessions
from cti_team._lib import samplestore as store
from cti_team._lib.layout import workspace_layout


@pytest.fixture
def layout(tmp_path):
    assert init.run(argparse.Namespace(folder=str(tmp_path / "ws"), org="acme"), None) == 0
    return workspace_layout(tmp_path / "ws")


BASES = {"ghidra-headless": "http://172.31.88.2:8080/mcp", "repythonnet": "http://172.31.88.10:8001/mcp"}


def test_a_claim_takes_free_addresses_never_the_workspace_ones_nor_another_session(layout):
    first = sessions.allocate(layout.root, BASES, [])
    assert first["addresses"] == {"ghidra-headless": "172.31.88.18", "repythonnet": "172.31.88.26"}
    second = sessions.allocate(layout.root, BASES, [])
    assert second["addresses"] == {"ghidra-headless": "172.31.88.34", "repythonnet": "172.31.88.42"}
    assert [claim["id"] for claim in sessions.live()] == sorted([first["id"], second["id"]])


def test_a_network_docker_already_has_is_not_claimed_and_a_full_range_is_refused(layout):
    import ipaddress

    taken = [ipaddress.ip_network("172.31.88.16/29"), ipaddress.ip_network("fd00::/64")]
    claim = sessions.allocate(layout.root, BASES, taken)
    assert claim["addresses"]["ghidra-headless"] == "172.31.88.26"
    with pytest.raises(sessions.SessionError, match="no free address"):
        sessions.allocate(layout.root, BASES, [], pool="172.31.88.0/28")


def test_a_claim_whose_process_is_gone_is_deleted(layout):
    claim = sessions.allocate(layout.root, BASES, [])
    claim["pid"] = 2 ** 22 + 12345                                    # no such process
    sessions.write(claim)
    assert sessions.live() == [] and not sessions.claim_path(claim["id"]).exists()


def test_inside_a_session_the_tools_use_its_addresses_and_named_containers(layout, monkeypatch):
    claim = sessions.allocate(layout.root, BASES, [])
    native, dotnet = ghidra.container_profile(layout), repythonnet.container_profile(layout)
    assert native.setting(layout, "url") == BASES["ghidra-headless"] and ghidra.container_name() == "cti-team-ghidra"
    monkeypatch.setenv(sessions.ENV, claim["id"])
    assert native.setting(layout, "url") == "http://172.31.88.18:8080/mcp"
    assert native.setting(layout, "url", session=False) == BASES["ghidra-headless"]
    assert dotnet.setting(layout, "upload_url") == "http://172.31.88.26:8001/upload"
    assert ghidra.container_name() == f"cti-team-ghidra-{claim['id']}"
    assert repythonnet.volume_name() == f"repythonnet-mcp-{claim['id']}_pythonnet_projects"
    # `cti-team build` inside a session still writes the workspace's own addresses.
    from cti_team import build
    from cti_team._lib.profiles import selected_profiles

    profiles, _ = selected_profiles(layout)
    assert build.mcp_config(layout, profiles)["mcpServers"]["ghidra"]["url"] == BASES["ghidra-headless"]
    assert build.mcp_config(layout, profiles, session=True)["mcpServers"]["ghidra"]["url"].startswith("http://172.31.88.18")


def test_the_session_starts_the_assistant_with_its_own_servers_then_cleans(layout, monkeypatch, capsys):
    seen = {}

    def fake_call(command, cwd):
        seen["command"], seen["cwd"], seen["session"] = command, cwd, os.environ.get(sessions.ENV)
        seen["config"] = json.loads(Path(command[3]).read_text())
        seen["live"] = [claim["id"] for claim in sessions.live()]
        return 7

    monkeypatch.setattr(session.shutil, "which", lambda name: "/usr/bin/claude")
    monkeypatch.setattr(session.subprocess, "call", fake_call)
    monkeypatch.setattr(containers, "taken_networks", lambda: [])
    monkeypatch.setattr(ghidra, "close", lambda profile: (True, "saved and closed abababababab..."))
    monkeypatch.setattr(repythonnet, "stop", lambda layout, profile, force=False: (force, "the .NET server"))
    monkeypatch.setattr(repythonnet, "purge", lambda profile: (True, "the volume x"))
    assert session.run(argparse.Namespace(list=False, words=["--", "--model", "opus"]), layout) == 7
    assert seen["command"][:3] == ["claude", "--strict-mcp-config", "--mcp-config"]
    assert seen["command"][4:] == ["--model", "opus"] and seen["cwd"] == layout.root
    assert seen["session"] and seen["live"] == [seen["session"]]
    assert seen["config"]["mcpServers"]["ghidra"]["url"] == "http://172.31.88.18:8080/mcp"
    assert seen["config"]["mcpServers"]["RePythonNET"]["url"] == "http://172.31.88.26:8001/mcp"
    out = capsys.readouterr().out
    assert "native tool: saved and closed" in out and "stopped" in out and "deleted" in out and "ended" in out
    assert sessions.live() == [] and not sessions.mcp_path(seen["session"]).exists()
    monkeypatch.setenv(sessions.ENV, "abcdef")
    assert session.run(argparse.Namespace(list=False, words=[]), layout) == 2      # no session inside a session


def test_close_all_touches_only_the_samples_of_its_own_session(layout, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(ghidra, "open_program", lambda: None)
    monkeypatch.setattr(repythonnet, "loaded_sessions", lambda layout: [])
    monkeypatch.setattr(repythonnet, "running", lambda: False)
    hashes = []
    for name in ("one", "two"):
        (tmp_path / name).write_bytes(name.encode())
        hashes.append(store.add(layout.samples, tmp_path / name)[0])
    mine, other = (sessions.allocate(layout.root, BASES, [])["id"] for _ in range(2))
    for claim, sha256 in ((mine, hashes[0]), (other, hashes[1])):
        monkeypatch.setenv(sessions.ENV, claim)
        assert sample.run(argparse.Namespace(action="open", sha256=[sha256]), layout) == 0
    closing = argparse.Namespace(action="close", sha256=[], all=True)
    monkeypatch.setenv(sessions.ENV, mine)
    assert sample.run(closing, layout) == 0
    assert not store.open_path(layout.samples, hashes[0]).exists()
    assert store.open_path(layout.samples, hashes[1]).exists()
    assert sessions.read(mine)["opened"] == [] and sessions.read(other)["opened"] == [hashes[1]]
    monkeypatch.delenv(sessions.ENV)                                   # a session started the usual way
    assert sample.run(closing, layout) == 0
    assert store.open_path(layout.samples, hashes[1]).exists() and "open in another session" in capsys.readouterr().out
