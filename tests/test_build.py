"""init + build on an empty folder give a complete adapter; a profile without [deny] is refused."""

import argparse
import json
import os

import pytest

from cti_team import build, init
from cti_team._lib.layout import workspace_layout
from cti_team._lib.profiles import ProfileError, load_profile


@pytest.fixture
def workspace(tmp_path):
    assert init.run(argparse.Namespace(folder=str(tmp_path / "ws"), org="acme"), None) == 0
    return tmp_path / "ws"


def test_init_creates_a_private_workspace(workspace):
    keys = workspace / "secrets" / "cti-team.env"
    assert keys.stat().st_mode & 0o077 == 0 and not (workspace / ".env").exists()
    assert (workspace / "secrets" / ".gitkeep").is_file() and (workspace / "samples" / "open").is_dir()
    names = {line.split("=")[0] for line in keys.read_text().splitlines()
             if "=" in line and not line.startswith("#")}
    assert {"MWDB_URL", "MWDB_API_KEY", "OPENCTI_URL", "OPENCTI_TOKEN", "JBX_API_KEY"} <= names
    assert (workspace / "templates" / "env.example").is_file()
    assert 'name = "acme"' in (workspace / "cti-team.toml").read_text()
    assert (workspace / "registry" / "families.toml").is_file()
    assert "RULE 0" in (workspace / "AGENTS.md").read_text()
    assert (workspace / "sandbox-env" / "Dockerfile").is_file()
    assert os.access(workspace / "sandbox-env" / "install.sh", os.X_OK)


def test_init_moves_the_old_keys_file(tmp_path):
    root = tmp_path / "old"
    root.mkdir()
    (root / ".env").write_text("MWDB_API_KEY=abc\n")
    assert init.run(argparse.Namespace(folder=str(root), org="acme"), None) == 0
    keys = root / "secrets" / "cti-team.env"
    assert keys.read_text() == "MWDB_API_KEY=abc\n" and keys.stat().st_mode & 0o077 == 0
    assert not (root / ".env").exists()


def test_build_writes_roles_skills_and_denies(workspace):
    agents = sorted(path.stem for path in (workspace / ".claude" / "agents").glob("*.md"))
    assert agents == ["cti-analyst", "developer", "hunter", "reverse-engineer"]
    skills = sorted(path.name for path in (workspace / ".claude" / "skills").iterdir())
    assert skills == ["analyze", "data-rules", "hunt", "pirs", "rules", "stix", "yara"]
    settings = json.loads((workspace / ".claude" / "settings.json").read_text())
    permissions = settings["permissions"]
    assert "mcp__ghidra__run_script" in permissions["deny"] and "Read(/secrets/**)" in permissions["deny"]
    assert "mcp__mwdb__mwdb_search" in permissions["allow"] and "mcp__ghidra__rename_function" in permissions["allow"]
    assert "mcp__opencti__execute_graphql_query" in permissions["allow"]     # reading a shared platform never asks
    # A change to a shared platform, a download and an admin tool get no rule: the assistant asks by default and
    # keeps the user's "always allow" answer. An `ask` rule would override that answer.
    assert "ask" not in permissions
    listed = set(permissions["allow"]) | set(permissions["deny"])
    for tool in ("mcp__mwdb__mwdb_upload_sample", "mcp__mwdb__mwdb_add_tag", "mcp__mwdb__mwdb_download_sample",
                 "mcp__ghidra__delete_project_file"):
        assert tool not in listed
    assert not set(permissions["allow"]) & set(permissions["deny"])
    assert "guard --hook" in json.dumps(settings["hooks"])
    reverse = (workspace / ".claude" / "agents" / "reverse-engineer.md").read_text()
    assert ".claude/references/re-first-look-native.md" in reverse and "<references>" not in reverse
    assert (workspace / ".claude" / "references" / "cti-known-family-mode.md").is_file()
    assert ".claude/references/cti-detection.md" in (workspace / ".claude" / "agents" / "cti-analyst.md").read_text()
    assert ".claude/references/cti-hunt-lead.md" in (workspace / ".claude" / "agents" / "cti-analyst.md").read_text()
    assert ".claude/references/cti-ach.md" in (workspace / ".claude" / "agents" / "cti-analyst.md").read_text()
    assert (workspace / "templates" / "case" / "ach.md").is_file()
    servers = json.loads((workspace / ".mcp.json").read_text())["mcpServers"]
    assert "KEY" not in json.dumps(servers).upper().replace("CTI_TEAM_HOME", "")


def test_init_twice_overwrites_nothing(workspace):
    (workspace / "cti-team.toml").write_text((workspace / "cti-team.toml").read_text() + "\n# mine\n")
    init.run(argparse.Namespace(folder=str(workspace), org="other"), None)
    assert "# mine" in (workspace / "cti-team.toml").read_text()


def test_override_replaces_a_role_and_dotnet_can_be_none(workspace):
    (workspace / "overrides" / "roles" / "hunter.md").write_text(
        "---\nname: hunter\ndescription: mine\ntier: standard\ncapabilities: [read]\n---\nMINE\n")
    config = workspace / "cti-team.toml"
    config.write_text(config.read_text().replace('dotnet = "repythonnet"', 'dotnet = "none"'))
    assert build.run(argparse.Namespace(force=False), workspace_layout(workspace)) == 0
    assert "MINE" in (workspace / ".claude" / "agents" / "hunter.md").read_text()
    reverse = (workspace / ".claude" / "agents" / "reverse-engineer.md").read_text()
    assert "RePythonNET" not in reverse and "No tool fills the `dotnet` slot" in reverse


def test_profile_without_deny_is_refused(workspace):
    folder = workspace / "overrides" / "integrations" / "ida"
    folder.mkdir(parents=True)
    (folder / "profile.toml").write_text(
        'name = "ida"\nslot = "native"\n[mcp]\nserver = "ida"\ntransport = "http"\nurl = "http://x"\n')
    with pytest.raises(ProfileError, match="deny"):
        load_profile(workspace_layout(workspace), "ida", "native")


def custom_profile(workspace, tools: str, deny: str = '[deny]\nreason = "scripts run code"\n'):
    folder = workspace / "overrides" / "integrations" / "ida"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "profile.toml").write_text(
        'name = "ida"\nslot = "native"\n[mcp]\nserver = "ida"\ntransport = "http"\nurl = "http://x"\n' + deny + tools)
    return load_profile(workspace_layout(workspace), "ida", "native")


def test_roles_get_named_tools_only_and_never_a_denied_one(workspace):
    front = (workspace / ".claude" / "agents" / "reverse-engineer.md").read_text().split("---")[1]
    tools = [tool.strip() for tool in front.split("tools:")[1].splitlines()[0].split(",")]
    assert "mcp__ghidra__get_pseudocode" in tools and "mcp__ghidra__rename_function" in tools
    assert "mcp__ghidra" not in tools                                  # no server-wide grant
    assert not {"mcp__ghidra__run_script", "mcp__ghidra__delete_project_file",
                "mcp__RePythonNET__pythonnet_load_from_url"} & set(tools)


def test_effect_classes_are_checked(workspace):
    tools = '[tools]\nstatic = ["read"]\nwrites = ["rename"]\nadmin = ["wipe"]\nruns = ["debug"]\n'
    profile = custom_profile(workspace, tools)
    assert profile.denied_tools == ["debug"]
    assert profile.expand(["static", "wipe"], "re") == ["read", "wipe"]
    for wanted, message in (("all", "list"), (["runs"], "denied"), (["debug"], "denied"), (["new_tool"], "classify")):
        with pytest.raises(ProfileError, match=message):
            profile.expand(wanted, "re")
    for tools, message in (("", "tools"), ('[tools]\nstatic = ["a"]\nruns = ["a"]\n', "two effects"),
                           ('[tools]\nstatic = ["a"]\nmagic = ["b"]\n', "unknown effect")):
        with pytest.raises(ProfileError, match=message):
            custom_profile(workspace, tools)
    with pytest.raises(ProfileError, match="no longer read"):
        custom_profile(workspace, '[tools]\nstatic = ["a"]\n', '[deny]\nreason = "x"\ntools = ["b"]\n')


def test_only_the_phases_are_commands_and_an_override_keeps_the_kind(workspace):
    skills = workspace / ".claude" / "skills"
    hidden = {path.parent.name for path in skills.glob("*/SKILL.md")
              if "user-invocable: false" in path.read_text()}
    assert hidden == {"data-rules", "rules"}
    override = workspace / "overrides" / "skills" / "rules" / "SKILL.md"
    override.parent.mkdir(parents=True, exist_ok=True)
    override.write_text("---\nname: rules\ndescription: mine\n---\n\n# My rules\n")
    assert build.run(argparse.Namespace(force=False), workspace_layout(workspace)) == 0
    text = (skills / "rules" / "SKILL.md").read_text()
    assert "# My rules" in text and "user-invocable: false" in text
