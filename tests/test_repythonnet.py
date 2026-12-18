"""`cti-team repythonnet`: a kept copy is zipped, never plain, and goes back from memory."""

import argparse
import shutil
import subprocess

import pytest

from cti_team import init, repythonnet
from cti_team._lib import samplestore as store
from cti_team._lib.layout import workspace_layout

CASE = "cd" * 32
PATH = "/data/pythonnet_projects/default/loader_patched.exe"
pytestmark = pytest.mark.skipif(not shutil.which("7z"), reason="7z writes the password-protected zips")


@pytest.fixture
def layout(tmp_path):
    assert init.run(argparse.Namespace(folder=str(tmp_path / "ws"), org="acme"), None) == 0
    layout = workspace_layout(tmp_path / "ws")
    (layout.root / "opencases" / CASE).mkdir(parents=True)
    return layout


def save(case=CASE, path=PATH):
    return argparse.Namespace(action="save", case=case, server_path=path)


def test_save_keeps_a_zip_and_no_plain_file(layout, monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(repythonnet, "fetch", lambda url: asked.append(url) or b"MZ renamed copy")
    assert repythonnet.run(save(), layout) == 0
    sha256 = store.sha256_of(b"MZ renamed copy")
    folder = layout.root / "opencases" / CASE / "repythonnet"
    assert sorted(path.name for path in folder.iterdir()) == [f"{sha256}.zip", "saved.tsv"]
    assert asked == ["http://172.31.88.10:8001/download?path=%2Fdata%2Fpythonnet_projects%2Fdefault%2Floader_patched.exe"]
    assert store.read_zip_only(folder, sha256) == b"MZ renamed copy"
    assert f"{sha256}\t15\tloader_patched.exe" in (folder / "saved.tsv").read_text()
    assert repythonnet.run(save(), layout) == 0 and "known" in capsys.readouterr().out
    assert repythonnet.names(layout, CASE) == {sha256: "loader_patched.exe"}


@pytest.mark.parametrize("path", ["/etc/passwd", "/data/pythonnet_projects/../../etc/passwd",
                                  "/data/pythonnet_projects/x/", "relative.exe"])
def test_save_refuses_a_path_outside_the_server_projects(layout, monkeypatch, path):
    monkeypatch.setattr(repythonnet, "fetch", lambda url: pytest.fail("nothing is fetched"))
    assert repythonnet.run(save(path=path), layout) == 2


def test_load_uploads_the_kept_bytes_under_their_hash(layout, monkeypatch, capsys):
    monkeypatch.setattr(repythonnet, "fetch", lambda url: b"MZ renamed copy")
    assert repythonnet.run(save(), layout) == 0
    sha256, sent = store.sha256_of(b"MZ renamed copy"), []
    monkeypatch.setattr(repythonnet, "upload",
                        lambda url, name, data: sent.append((url, name, data)) or {"path": f"/up/{name}"})
    assert repythonnet.run(argparse.Namespace(action="load", case=CASE[:10], sha256=sha256[:8]), layout) == 0
    assert sent == [("http://172.31.88.10:8001/upload", sha256, b"MZ renamed copy")]
    assert f"binary_path=/up/{sha256}" in capsys.readouterr().out
    assert repythonnet.run(argparse.Namespace(action="load", case=CASE, sha256="00"), layout) == 1


def test_without_a_dotnet_server_there_is_nothing_to_save(layout):
    config = layout.root / "cti-team.toml"
    config.write_text(config.read_text().replace('dotnet = "repythonnet"', 'dotnet = "none"'))
    assert repythonnet.run(save(), workspace_layout(layout.root)) == 2


@pytest.fixture
def server(layout, monkeypatch):
    """The .NET server replaced by a state and a recorder of compose calls: docker is never called."""
    state = {"running": False, "sessions": None, "calls": []}

    def fake_compose(profile, environment, *arguments, **options):
        state["calls"].append((arguments, environment))
        if "--volumes" in arguments:
            state["volume"] = False
        state["running"] = arguments[0] == "up"
        return subprocess.CompletedProcess(arguments, 0, "", "")

    monkeypatch.setattr(repythonnet.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(repythonnet, "compose", fake_compose)
    monkeypatch.setattr(repythonnet, "image_present", lambda profile: True)
    monkeypatch.setattr(repythonnet, "running", lambda: state["running"])
    monkeypatch.setattr(repythonnet, "volume_present", lambda: state.get("volume", False))
    monkeypatch.setattr(repythonnet, "mcp_answers", lambda url: state["running"])
    monkeypatch.setattr(repythonnet, "sessions", lambda layout: state["sessions"] if state["running"] else None)
    return state


def action(name, **values):
    return argparse.Namespace(action=name, **{"timeout": 5, "force": False, **values})


def test_start_gives_the_container_its_address_and_no_port(layout, server, capsys):
    assert repythonnet.run(action("start"), layout) == 0
    arguments, environment = server["calls"][-1]
    assert arguments == ("up", "-d", "--no-build")
    assert environment == {"PYTHONNET_MCP_ADDRESS": "172.31.88.10", "PYTHONNET_MCP_SUBNET": "172.31.88.8/29"}
    assert repythonnet.run(action("start"), layout) == 0 and len(server["calls"]) == 1      # already running
    assert "already started" in capsys.readouterr().out


def test_start_refuses_a_url_on_localhost_and_a_missing_image(layout, server, monkeypatch, capsys):
    monkeypatch.setattr(repythonnet, "image_present", lambda profile: False)
    assert repythonnet.run(action("start"), layout) == 1
    assert "cti-team repythonnet build" in capsys.readouterr().err
    config = layout.root / "cti-team.toml"
    config.write_text(config.read_text() + '\n[tools.repythonnet]\nurl = "http://127.0.0.1:8001/mcp"\n')
    assert repythonnet.run(action("start"), workspace_layout(layout.root)) == 2
    assert "no port is published" in capsys.readouterr().err and server["calls"] == []


def test_stop_is_refused_while_a_binary_is_loaded(layout, server, capsys):
    server.update(running=True, sessions=["default (loader.exe)"])
    assert repythonnet.run(action("stop"), layout) == 1
    out = capsys.readouterr().out
    assert "REFUSED" in out and "default (loader.exe)" in out and "pythonnet_save_binary" in out
    assert server["running"] and server["calls"] == []
    assert repythonnet.run(action("stop", force=True), layout) == 0
    assert not server["running"] and server["calls"][-1][0] == ("down",)
    assert "dropped (--force)" in capsys.readouterr().out


def test_stop_with_nothing_loaded_keeps_the_volume(layout, server):
    server.update(running=True, sessions=[])
    assert repythonnet.run(action("stop"), layout) == 0
    assert server["calls"] == [(("down",), {})]                      # never `down -v`: the volume stays
    assert repythonnet.run(action("stop"), layout) == 0              # not running: nothing to check


def test_purge_deletes_the_volume_only_while_the_server_is_stopped(layout, server, capsys):
    server.update(running=True, sessions=[], volume=True)
    assert repythonnet.run(action("purge"), layout) == 1
    assert "REFUSED" in capsys.readouterr().out and server["volume"] and server["calls"] == []
    server.update(running=False)
    assert repythonnet.run(action("purge"), layout) == 0
    assert server["calls"][-1][0] == ("down", "--volumes") and not server["volume"]
    assert "deleted" in capsys.readouterr().out
    assert repythonnet.run(action("purge"), layout) == 0             # no volume: nothing to delete
    assert server["calls"][-1][0] == ("down",) and "nothing to delete" in capsys.readouterr().out


def test_closing_every_sample_stops_the_server_only_when_nothing_is_loaded(layout, server, monkeypatch, capsys):
    from cti_team import ghidra, sample

    monkeypatch.setattr(ghidra, "open_program", lambda: None)
    monkeypatch.setattr(repythonnet, "loaded_sessions", lambda layout: server["sessions"] or [])
    closing = argparse.Namespace(action="close", sha256=[], all=True)
    server.update(running=True, sessions=["default (loader.exe)"])
    assert sample.run(closing, layout) == 0
    assert server["running"] and "left running" in capsys.readouterr().out
    server.update(sessions=[])
    assert sample.run(closing, layout) == 0
    assert not server["running"] and "stopped" in capsys.readouterr().out


def test_build_fetches_the_pinned_commit_by_default_and_takes_a_checkout(tmp_path):
    assert repythonnet.build_environment(None) == {}
    recipe = repythonnet.Path(repythonnet.__file__).parents[2] / "integrations" / "repythonnet" / "container"
    assert "RePythonNET-MCP.git#1056cfd" in (recipe / repythonnet.BUILD_COMPOSE).read_text()
    (tmp_path / "dll").mkdir()
    (tmp_path / "server.py").write_text("")
    assert repythonnet.build_environment(str(tmp_path)) == {"REPYTHONNET_SOURCE": str(tmp_path)}
    with pytest.raises(ValueError, match="not a checkout"):
        repythonnet.build_environment(str(tmp_path / "dll"))
