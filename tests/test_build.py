"""init + build on an empty folder give the adapter of the skeleton; a profile without [deny] is refused."""

import argparse
import json
import re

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
    assert 'name = "acme"' in (workspace / "cti-team.toml").read_text()
    assert (workspace / "sandbox-env" / "Dockerfile").is_file()
    assert (workspace / "cases").is_dir() and (workspace / "overrides" / "roles").is_dir()
    assert (workspace / "modules" / "extractors").is_dir()


# The safety rules reach the assistant whole, from the one file that holds them.
def test_build_creates_the_folder_of_cross_case_work(workspace):
    assert (workspace / "pirs").is_dir() and (workspace / "reports").is_dir()
    allowed = json.loads((workspace / ".claude" / "settings.json").read_text())["permissions"]["allow"]
    assert "Write(/pirs/**)" in allowed and "Write(/reports/**)" in allowed


def test_agents_file_carries_the_whole_safety_file(workspace):
    from cti_team._lib.layout import product_root
    safety = (product_root() / "core" / "safety.md").read_text().split("\n", 1)[1].strip()
    agents = (workspace / "AGENTS.md").read_text()
    assert safety in agents and "RULE 0" in agents and "RULE 1" in agents and "{{" not in agents
    assert (workspace / "CLAUDE.md").read_text() == "@AGENTS.md\n"


# The four roles: each loads its skill, only the analyst starts the others, and the main session runs as it.
def test_the_product_ships_four_thin_roles(workspace):
    claude = workspace / ".claude"
    roles = {path.stem: path.read_text() for path in claude.glob("agents/*.md")}
    assert sorted(roles) == ["cti-analyst", "developer", "hunter", "reverse-engineer"]
    skills = {"cti-analyst": "cti", "developer": "development", "hunter": "hunting",
              "reverse-engineer": "reverse-engineering"}
    for name, text in roles.items():
        front = text.split("---")[1]
        assert f"skills:\n  - {skills[name]}\n" in front and "main:" not in front
        assert ("Agent" in front.split("tools:")[1].splitlines()[0].split(", ")) == (name == "cti-analyst")
        assert "RULE 0" not in text
    assert json.loads((claude / "settings.json").read_text())["agent"] == "cti-analyst"
    from cti_team._lib.layout import product_root
    for source in (product_root() / "core" / "roles").glob("*.md"):         # thin: the skill holds the method
        assert len(source.read_text().splitlines()) < 70, source.name
    assert "mcp__ghidra__get_pseudocode" in roles["reverse-engineer"]
    assert "mcp__ghidra__" not in roles["hunter"] and "Bash" in roles["developer"]
    assert "Bash" not in roles["cti-analyst"].split("---")[1]            # the analyst runs nothing itself
    assert "mcp__mwdb__mwdb_upload_sample" in roles["cti-analyst"]      # and feeds the sample repository
    assert "mcp__mwdb__mwdb_upload_sample" not in roles["hunter"]


# The product ships no shared reference yet, and skills with their own references.
def test_the_product_ships_its_skills_with_their_references(workspace):
    claude = workspace / ".claude"
    assert not list(claude.glob("references/*"))
    skills = ["cti", "development", "hunting", "reverse-engineering", "stix", "yara"]
    assert sorted(path.name for path in claude.glob("skills/*")) == skills
    for name in skills:
        skill = claude / "skills" / name
        text = (skill / "SKILL.md").read_text()
        assert text.startswith(f"---\nname: {name}\n") and "user-invocable" not in text
        assert "RULE 0" not in text
        pages = [skill / "SKILL.md", *sorted((skill / "references").glob("*.md"))]
        for page in pages:                                  # every link between the pages leads to a file
            for target in re.findall(r"\]\(([^):]+\.md)\)", page.read_text()):
                assert (page.parent / target).is_file(), f"{page.name}: {target}"
    assert (claude / "skills/development/references/templates/extractor/toyfamily_extractor.py").is_file()


def test_build_writes_settings_and_denies(workspace):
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
    assert "doctor --preflight" in json.dumps(settings["hooks"]["SessionStart"])
    servers = json.loads((workspace / ".mcp.json").read_text())["mcpServers"]
    assert "KEY" not in json.dumps(servers).upper().replace("CTI_TEAM_HOME", "")


def test_init_twice_overwrites_nothing(workspace):
    (workspace / "cti-team.toml").write_text((workspace / "cti-team.toml").read_text() + "\n# mine\n")
    init.run(argparse.Namespace(folder=str(workspace), org="other"), None)
    assert "# mine" in (workspace / "cti-team.toml").read_text()


def test_init_reports_a_folder_it_adds(workspace, capsys):
    (workspace / "modules" / "extractors").rmdir()
    init.run(argparse.Namespace(folder=str(workspace), org="acme"), None)
    assert "created modules/extractors/" in capsys.readouterr().out
    init.run(argparse.Namespace(folder=str(workspace), org="acme"), None)
    assert "nothing to create" in capsys.readouterr().out


ROLE = ("---\nname: reader\ndescription: reads code\ntier: deep\ncapabilities: [read, shell]\n"
        "slots:\n  native: [static, writes]\n  dotnet: [static]\n  repository: [static]\n"
        "---\nBODY, see <references>/notes.md\n")


# A role, a skill and a reference placed in the workspace are built as the product's will be.
def rebuilt_with_a_role(workspace, dotnet: str = "repythonnet"):
    (workspace / "overrides" / "roles" / "reader.md").write_text(ROLE)
    (workspace / "overrides" / "references" / "notes.md").write_text("# Notes\n")
    skill = workspace / "overrides" / "skills" / "look" / "SKILL.md"
    skill.parent.mkdir(parents=True, exist_ok=True)
    skill.write_text("---\nname: look\ndescription: a first look\n---\n\n# Look\n")
    config = workspace / "cti-team.toml"
    config.write_text(config.read_text().replace('dotnet = "repythonnet"', f'dotnet = "{dotnet}"'))
    assert build.run(argparse.Namespace(force=False), workspace_layout(workspace)) == 0
    return (workspace / ".claude" / "agents" / "reader.md").read_text()


def test_a_role_a_skill_and_a_reference_are_built(workspace):
    role = rebuilt_with_a_role(workspace)
    assert "model: opus" in role and "BODY" in role
    assert ".claude/references/notes.md" in role and "<references>" not in role
    assert (workspace / ".claude" / "references" / "notes.md").is_file()
    assert "## Tools in this workspace" in role and "MWDB" in role    # the notes of a tool that has some
    assert "# Look" in (workspace / ".claude" / "skills" / "look" / "SKILL.md").read_text()


def test_dotnet_can_be_none(workspace):
    role = rebuilt_with_a_role(workspace, dotnet="none")
    assert "RePythonNET" not in role and "No tool fills the `dotnet` slot" in role


def test_a_role_pointing_to_a_missing_reference_stops_the_build(workspace):
    (workspace / "overrides" / "roles" / "reader.md").write_text(ROLE.replace("notes.md", "absent.md"))
    with pytest.raises(SystemExit, match="absent.md"):
        build.run(argparse.Namespace(force=False), workspace_layout(workspace))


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
    front = rebuilt_with_a_role(workspace).split("---")[1]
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


def test_a_skill_under_internals_is_not_a_command(workspace):
    hidden = workspace / "overrides" / "skills" / "_internals" / "shared" / "SKILL.md"
    hidden.parent.mkdir(parents=True, exist_ok=True)
    hidden.write_text("---\nname: shared\ndescription: loaded by others\n---\n\n# Shared\n")
    rebuilt_with_a_role(workspace)
    skills = workspace / ".claude" / "skills"
    assert "user-invocable: false" in (skills / "shared" / "SKILL.md").read_text()
    assert "user-invocable: false" not in (skills / "look" / "SKILL.md").read_text()
