"""`cti-team ghidra`: one program at a time in a container. Docker is never called here."""

import argparse
import subprocess

import pytest

from cti_team import doctor, ghidra, init
from cti_team._lib import containers
from cti_team._lib import samplestore as store
from cti_team._lib.layout import workspace_layout

SHA = "ab" * 32


@pytest.fixture
def layout(tmp_path):
    assert init.run(argparse.Namespace(folder=str(tmp_path / "ws"), org="acme"), None) == 0
    return workspace_layout(tmp_path / "ws")


def opening(**changes):
    values = {"action": "open", "sha256": SHA, "case": None, "raw": None, "base": None, "no_wait": True,
              "timeout": 5}
    return argparse.Namespace(**{**values, **changes})


@pytest.fixture
def docker_calls(layout, monkeypatch):
    """A workspace with one open sample, docker and compose replaced by recorders."""
    calls = []
    monkeypatch.setattr(store, "resolve", lambda samples, prefix: SHA)
    path = store.open_path(layout.samples, SHA)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"data")
    monkeypatch.setattr(ghidra.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(ghidra, "image_present", lambda profile: True)
    monkeypatch.setattr(ghidra, "open_program", lambda: None)

    def fake_compose(profile, environment, *arguments, **options):
        calls.append((arguments, environment))
        return subprocess.CompletedProcess(arguments, 0, "", "")

    monkeypatch.setattr(ghidra, "compose", fake_compose)
    return calls


def test_headless_is_the_default_and_offers_no_file_or_script_tool(layout):
    profile = ghidra.container_profile(layout)
    assert profile is not None and profile.name == "ghidra-headless" and profile.server == "ghidra"
    front = (layout.root / ".claude" / "agents" / "reverse-engineer.md").read_text()
    tools = front.split("---")[1].split("tools:")[1].splitlines()[0]
    assert "mcp__ghidra__get_pseudocode_batch" in tools
    for name in ("import_file", "open_program", "export_program", "save_project", "run_script"):
        assert f"mcp__ghidra__{name}" not in tools
    assert "cti-team ghidra open" in front


def test_a_tool_reached_by_url_is_not_started_by_cti_team(layout):
    folder = layout.root / "overrides" / "integrations" / "ida"
    folder.mkdir(parents=True)
    (folder / "profile.toml").write_text(
        'name = "ida"\nslot = "native"\n[mcp]\nserver = "ida"\ntransport = "http"\nurl = "http://x"\n'
        '[deny]\nreason = "scripts run code"\n[tools]\nstatic = ["read"]\n')
    config = layout.root / "cti-team.toml"
    config.write_text(config.read_text().replace('native = "ghidra-headless"', 'native = "ida"'))
    other = workspace_layout(layout.root)
    assert ghidra.container_profile(other) is None
    assert ghidra.run(opening(), other) == 2


def test_open_mounts_one_file_and_passes_only_checked_values(layout, docker_calls):
    assert ghidra.run(opening(raw="x86:LE:64:default", base="0x10000"), layout) == 0
    arguments, environment = docker_calls[-1]
    assert arguments[:2] == ("up", "-d") and "--no-build" in arguments
    assert environment["GHIDRA_SAMPLE"] == str(layout.samples / "open" / SHA)
    assert environment["GHIDRA_PROGRAM"] == SHA
    assert environment["GHIDRA_PROJECTS"] == str(layout.root / "opencases" / SHA / "ghidra")
    assert environment["GHIDRA_LANGUAGE"] == "x86:LE:64:default" and environment["GHIDRA_BASE"] == "0x10000"
    assert environment["GHIDRA_MCP_ADDRESS"] == "172.31.88.2"
    assert environment["GHIDRA_MCP_SUBNET"] == "172.31.88.0/29"


def test_the_url_names_the_container_on_its_own_small_network():
    assert containers.network_of("http://10.9.8.20:8080/mcp", 8080, "Ghidra") == ("10.9.8.20", "10.9.8.16/29")
    for url, said in (("http://127.0.0.1:8888/mcp", "no port is published"), ("http://ghidra:8080/mcp", "private"),
                      ("http://8.8.8.8:8080/mcp", "private"), ("http://172.31.88.2:8888/mcp", "port 8080"),
                      ("http://172.31.88.1:8080/mcp", "cannot be"), ("http://172.31.88.7:8080/mcp", "cannot be")):
        with pytest.raises(containers.AddressError, match=said):
            containers.network_of(url, 8080, "Ghidra")


def test_open_refuses_a_url_that_is_not_the_container_address(layout, docker_calls, capsys):
    config = layout.root / "cti-team.toml"
    config.write_text(config.read_text() + '\n[tools.ghidra-headless]\nurl = "http://127.0.0.1:8888/mcp"\n')
    assert ghidra.run(opening(), workspace_layout(layout.root)) == 2
    assert "172.31.88.2:8080" in capsys.readouterr().err and docker_calls == []


@pytest.mark.parametrize("changes", [{"raw": "x86; rm -rf /"}, {"raw": "x86"}, {"base": "0x10"},
                                     {"raw": "x86:LE:64:default", "base": "4096"}])
def test_open_refuses_a_bad_language_or_base(layout, docker_calls, changes):
    assert ghidra.run(opening(**changes), layout) == 2
    assert docker_calls == []


def test_open_needs_the_open_copy_and_the_image(layout, docker_calls, monkeypatch, capsys):
    store.open_path(layout.samples, SHA).unlink()
    assert ghidra.run(opening(), layout) == 1
    assert "cti-team sample open" in capsys.readouterr().err
    store.open_path(layout.samples, SHA).write_bytes(b"data")
    monkeypatch.setattr(ghidra, "image_present", lambda profile: False)
    assert ghidra.run(opening(), layout) == 1
    assert "cti-team ghidra build" in capsys.readouterr().err
    assert docker_calls == []


def test_open_of_the_program_already_open_starts_nothing(layout, docker_calls, monkeypatch):
    monkeypatch.setattr(ghidra, "open_program", lambda: SHA)
    assert ghidra.run(opening(), layout) == 0
    assert docker_calls == []


CASE = "cd" * 32


def make_project(layout, case, sha256):
    folder = layout.root / "opencases" / case / "ghidra"
    index = folder / f"{sha256}.rep" / "idata" / "~index.dat"
    index.parent.mkdir(parents=True)
    index.write_text(f"VERSION=1\n/\n  00000000:{sha256}:7f011a99\nNEXT-ID:1\n")
    (folder / f"{sha256}.gpr").touch()
    return folder


def test_projects_are_kept_per_case_and_ignored_by_git(layout):
    assert ghidra.project_programs(layout, CASE) == []
    folder = make_project(layout, CASE, SHA)
    (folder / "half.gpr").touch()                       # an import that never finished: no index
    assert ghidra.project_programs(layout, CASE) == [SHA] and ghidra.has_project(layout, CASE, SHA)
    assert ghidra.cases_of(layout, SHA) == [CASE]
    assert "opencases/" in (layout.root / ".gitignore").read_text()


def test_open_finds_the_case_of_a_program_or_asks_which(layout, docker_calls, monkeypatch, capsys):
    assert ghidra.run(opening(), layout) == 0                       # no project yet: its own case
    assert docker_calls[-1][1]["GHIDRA_PROJECTS"].endswith(f"opencases/{SHA}/ghidra")
    make_project(layout, CASE, SHA)
    (layout.root / "opencases" / SHA).rename(layout.root / "opencases" / "moved")
    assert ghidra.run(opening(), layout) == 0                       # one project, in another case: reused
    assert docker_calls[-1][1]["GHIDRA_PROJECTS"].endswith(f"opencases/{CASE}/ghidra")
    make_project(layout, "ef" * 32, SHA)
    assert ghidra.run(opening(), layout) == 2 and "--case" in capsys.readouterr().err
    assert ghidra.run(opening(case=CASE[:16]), layout) == 0
    assert docker_calls[-1][1]["GHIDRA_PROJECTS"].endswith(f"opencases/{CASE}/ghidra")


def test_doctor_accepts_nothing_open_but_not_a_missing_image(layout, monkeypatch):
    profile = ghidra.container_profile(layout)
    monkeypatch.setattr(ghidra, "open_program", lambda: None)
    for present, level in ((True, "ok"), (False, "FAIL"), (None, "FAIL")):
        monkeypatch.setattr(ghidra, "image_present", lambda profile, present=present: present)
        report = doctor.Report()
        doctor.check_container(profile, "http://172.31.88.2:8080/mcp", "slot native", "FAIL", report)
        assert report.failures == (0 if level == "ok" else 1)


def test_closing_the_sample_saves_and_stops_the_program_it_serves(layout, tmp_path, monkeypatch, capsys):
    from cti_team import sample

    (tmp_path / "file").write_bytes(b"data")
    sha256, _ = store.add(layout.samples, tmp_path / "file")
    store.open_sample(layout.samples, sha256)
    closed = []
    monkeypatch.setattr(ghidra, "open_program", lambda: sha256)
    monkeypatch.setattr(ghidra, "close", lambda profile: closed.append(profile.name) or (True, "saved"))
    assert sample.run(argparse.Namespace(action="close", sha256=[sha256], all=False), layout) == 0
    assert closed == ["ghidra-headless"] and "native tool: saved" in capsys.readouterr().out
    assert not store.open_path(layout.samples, sha256).exists()


def test_close_all_always_saves_what_the_native_tool_serves(layout, monkeypatch, capsys):
    from cti_team import repythonnet, sample

    closed = []
    monkeypatch.setattr(ghidra, "open_program", lambda: SHA)             # its open copy is already gone
    monkeypatch.setattr(ghidra, "close", lambda profile: closed.append(profile.name) or (True, "saved"))
    monkeypatch.setattr(repythonnet, "loaded_sessions", lambda layout: ["default (loader.exe)"])
    assert sample.run(argparse.Namespace(action="close", sha256=[], all=True), layout) == 0
    out = capsys.readouterr().out
    assert closed == ["ghidra-headless"] and "native tool: saved" in out
    assert "still loaded: default (loader.exe)" in out and "cti-team repythonnet save" in out


def test_build_downloads_by_default_and_takes_local_folders(tmp_path):
    def plan(**given):
        return ghidra.build_plan(argparse.Namespace(**{"ghidra": None, "extension": None, "jdk_image": None, **given}))

    assert plan() == (["build"], {})
    release, extension = tmp_path / "ghidra", tmp_path / "GhidrAssistMCP"
    (release / "support").mkdir(parents=True)
    (release / "support" / "analyzeHeadless").write_text("")
    (extension / "ghidra_scripts").mkdir(parents=True)
    (extension / "extension.properties").write_text("")
    words, environment = plan(ghidra=str(release), extension=str(extension))
    assert words == ["-f", ghidra.LOCAL_COMPOSE, "build"] and environment["GHIDRA_INSTALL_DIR"] == str(release)
    with pytest.raises(ghidra.GhidraError, match="together"):
        plan(ghidra=str(release))
    with pytest.raises(ghidra.GhidraError, match="not a Ghidra release folder"):
        plan(ghidra=str(extension), extension=str(extension))
