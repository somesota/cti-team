"""Build the assistant adapter of a workspace from core/, the tool profiles and overrides/.

    cti-team build [--force]

Writes, inside the workspace only:
    AGENTS.md            the safety rules, from core/safety.md, and the tools of the workspace
    CLAUDE.md            one line importing AGENTS.md
    .claude/settings.json  permissions, the denied tool operations, the pre-execution guard hook
    .mcp.json            the tool servers of the selected profiles (no secret)
    .claude/agents/      one file per role of core/roles/, with the usage notes of its tools
    .claude/skills/      one folder per skill of core/skills/, with its references/ folder
    .claude/references/  the files of core/references/, read by a role on demand

The role marked `main: true` is the one the main session runs as (`agent` in settings.json).
The product ships no shared reference yet: that folder is written only when core/ or
overrides/ holds some. A file in overrides/roles/<name>.md,
overrides/skills/<name>/SKILL.md, overrides/references/<name>.md or overrides/integrations/<name>/
replaces the product's. Run it again after changing cti-team.toml or an override. `--force`
replaces a settings.json this command did not write.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

from cti_team._lib.layout import Layout, product_root
from cti_team._lib.profiles import DENIED_EFFECTS, EFFECTS, Profile, ProfileError, load_slots, selected_profiles

MARKER = "cti-team build"
CAPABILITY_TOOLS = {
    "read": ["Read", "Grep", "Glob"],
    "write": ["Write", "Edit"],
    "shell": ["Bash"],
    "web": ["WebSearch", "WebFetch"],
    "agents": ["Agent"],                   # may start the other roles as agents
}
DEFAULT_MODELS = {"deep": "opus", "standard": "sonnet"}


# The small subset of front matter used by core/: scalars, [lists] and one nested table.
def parse_front_matter(text: str) -> tuple[dict, str]:
    if not text.startswith("---\n"):
        return {}, text
    end = text.index("\n---\n", 4)
    fields: dict = {}
    table = None
    for line in text[4:end].splitlines():
        if not line.strip():
            continue
        nested = line.startswith("  ")
        key, _, value = line.strip().partition(":")
        value = value.strip()
        if value.startswith("[") and value.endswith("]"):
            parsed: object = [item.strip() for item in value[1:-1].split(",") if item.strip()]
        else:
            parsed = value
        if nested and table is not None:
            fields[table][key] = parsed
        elif value == "":
            table = key
            fields[key] = {}
        else:
            table = None
            fields[key] = parsed
    return fields, text[end + 5:]


# The role files, by file name: core/roles, replaced file by file by overrides/roles.
def role_sources(layout: Layout) -> dict[str, Path]:
    found = {}
    for base in (product_root() / "core" / "roles", layout.root / "overrides" / "roles"):
        for path in sorted(base.glob("*.md")) if base.is_dir() else []:
            found[path.name] = path
    return found


REFERENCE_PLACEHOLDER = "<references>/"
REFERENCE_FOLDER = ".claude/references"


# On-demand reference files of the roles: core/references, replaced file by file by overrides.
def reference_sources(layout: Layout) -> dict[str, Path]:
    found = {}
    for base in (product_root() / "core" / "references", layout.root / "overrides" / "references"):
        for path in sorted(base.glob("*.md")) if base.is_dir() else []:
            found[path.name] = path
    return found


# Point `<references>/x.md` at the built folder; a pointer to a missing file stops the build.
def resolve_references(text: str, name: str, available: dict[str, Path]) -> str:
    for wanted in sorted(set(re.findall(re.escape(REFERENCE_PLACEHOLDER) + r"([A-Za-z0-9_.-]+\.md)", text))):
        if wanted not in available:
            raise SystemExit(f"error: {name} points to the reference '{wanted}', which does not exist")
    return text.replace(REFERENCE_PLACEHOLDER, REFERENCE_FOLDER + "/")


def role_tools(fields: dict, profiles: dict[str, Profile]) -> list[str]:
    tools: list[str] = []
    for capability in fields.get("capabilities", []):
        tools += [tool for tool in CAPABILITY_TOOLS[capability] if tool not in tools]
    for slot, wanted in fields.get("slots", {}).items():
        profile = profiles.get(slot)
        if profile is None:
            continue
        try:                                   # always explicit names: a new tool of the server is not exposed
            names = profile.expand(wanted, fields.get("name", "?"))
        except ProfileError as error:
            raise SystemExit(f"error: {error}") from error
        tools += [f"mcp__{profile.server}__{name}" for name in names]
    return tools


def build_role(layout: Layout, path: Path, profiles: dict[str, Profile]) -> str:
    fields, body = parse_front_matter(path.read_text(encoding="utf-8"))
    models = {**DEFAULT_MODELS, **layout.config.get("models", {})}
    front = [
        "---",
        f"name: {fields['name']}",
        f"description: {fields['description']}",
        f"model: {models[fields.get('tier', 'standard')]}",
        f"tools: {', '.join(role_tools(fields, profiles))}",
    ]
    if fields.get("skills"):
        front += ["skills:"] + [f"  - {name}" for name in fields["skills"]]
    front.append("---")
    usage = [profiles[slot].usage().strip() for slot in fields.get("slots", {}) if slot in profiles]
    usage = [part for part in usage if part]                # a tool described in a skill has no usage notes
    missing = [slot for slot in fields.get("slots", {}) if slot not in profiles]
    text = "\n".join(front) + "\n" + body.rstrip("\n") + "\n"
    if usage or missing:
        text += "\n## Tools in this workspace\n\n" + "\n\n".join(part for part in usage if part) + "\n"
        for slot in missing:
            text += f"\nNo tool fills the `{slot}` slot in this workspace: say so when a task needs it.\n"
    return text


def build_skill(path: Path, internal: bool) -> tuple[str, str]:
    fields, body = parse_front_matter(path.read_text(encoding="utf-8"))
    front = ["---", f"name: {fields['name']}", f"description: {fields['description']}"]
    if internal:
        front.append("user-invocable: false")
    front.append("---")
    return fields["name"], "\n".join(front) + "\n" + body


INTERNAL_SKILLS = "_internals"


# Each skill's source file and whether it is internal, one per skill folder name.
#
# A skill under `_internals/` is loaded by the roles and the other skills, never typed by
# the user. An override replaces the skill of the same name and keeps its kind, wherever
# the override sits.
def skill_sources(layout: Layout) -> list[tuple[Path, bool]]:
    paths: dict[str, Path] = {}
    internal: set[str] = set()
    for base in (product_root() / "core" / "skills", layout.root / "overrides" / "skills"):
        for path in sorted(base.rglob("SKILL.md")) if base.is_dir() else []:
            name = path.parent.name
            paths[name] = path                              # an override replaces the core file
            if INTERNAL_SKILLS in path.relative_to(base).parts:
                internal.add(name)                          # and keeps the kind the core gave it
    return [(path, name in internal) for name, path in paths.items()]


# The tool servers of the workspace. `session=True`: with the addresses of the running session
# (`cti-team session`), for that session's own file; `.mcp.json` always holds the workspace's.
def mcp_config(layout: Layout, profiles: dict[str, Profile], session: bool = False) -> dict:
    servers = {}
    for profile in profiles.values():
        if profile.transport == "http":
            servers[profile.server] = {"type": "http", "url": profile.setting(layout, "url", session=session)}
        else:
            servers[profile.server] = {
                "command": "cti-team",
                "args": ["mcp", profile.name],
                "env": {"CTI_TEAM_HOME": str(layout.root)},
            }
    return {"mcpServers": servers}


def settings(profiles: dict[str, Profile], main_role: str | None = None) -> dict:
    allow = [
        "Bash(cti-team *)", "Bash(yara *)", "Bash(yarac *)", "Bash(sha256sum *)", "Bash(sha512sum *)",
        "Bash(ls *)", "Bash(date *)", "Bash(mkdir -p cases/*)", "Bash(mkdir -p modules/*)",
        "Bash(mkdir -p pirs/*)", "Bash(mkdir -p reports/*)",
        "Read(/cases/**)", "Write(/cases/**)", "Edit(/cases/**)",
        "Read(/pirs/**)", "Write(/pirs/**)", "Edit(/pirs/**)",
        "Read(/reports/**)", "Write(/reports/**)", "Edit(/reports/**)",
        "Read(/modules/**)", "Write(/modules/**)", "Edit(/modules/**)",
        "Read(/sandbox-env/**)", "Read(/.claude/references/**)", "Read(/.claude/skills/**)",
        "Read(/AGENTS.md)", "Read(/cti-team.toml)",
    ]
    deny = ["Read(/secrets/**)", "Edit(/secrets/**)", "Write(/secrets/**)",
            "Read(.env)", "Read(**/.env)", "Read(**/*.env)", "Read(**/.env.*)",
            "Bash(git commit *)", "Bash(git push *)"]
    # Tools of the integrations, by effect: reading never asks (the `reads` of a shared platform
    # included: a query), what runs code or contacts a host is denied. A change to a shared
    # platform and the project and deletion tools (`admin`) get no rule: the assistant asks by
    # default and the user's "always allow" answer is kept. An `ask` rule would win over that
    # answer and repeat the question forever.
    for profile in profiles.values():
        def named(*effects: str, profile: Profile = profile) -> list[str]:
            return [f"mcp__{profile.server}__{name}" for name in profile.tools_of(*effects)]
        allow += named("static")
        for tool in named("writes"):
            reads = tool.rsplit("__", 1)[1] in profile.reads_without_asking
            if profile.writes_permission != "ask" or reads:
                allow.append(tool)
        deny += named(*DENIED_EFFECTS)
    return {
        "_generated_by": MARKER,
        **({"agent": main_role} if main_role else {}),      # the role the main session runs as
        "permissions": {"allow": allow, "deny": deny},
        "hooks": {
            "PreToolUse": [{"matcher": "Bash", "hooks": [
                {"type": "command", "command": "cti-team guard --hook claude-code"}]}],
            # The preflight: its table is put in the session's context when the session starts.
            "SessionStart": [{"matcher": "startup", "hooks": [
                {"type": "command", "command": "cti-team doctor --preflight", "timeout": 60}]}],
        },
    }


def tools_table(profiles: dict[str, Profile]) -> str:
    lines = ["| Slot | Tool | Status | Tools by effect | Denied operations |", "|---|---|---|---|---|"]
    slots = load_slots()
    for slot in slots:
        profile = profiles.get(slot)
        if profile is None:
            lines.append(f"| `{slot}` | none | | | |")
            continue
        denied = ", ".join(f"`{name}`" for name in profile.denied_tools) or "none"
        lines.append(f"| `{slot}` | {profile.data.get('summary', profile.name)} | "
                     f"{profile.data.get('status', '')} | "
                     + ", ".join(f"{len(profile.tools_of(effect))} {effect}" for effect in EFFECTS
                                 if profile.tools_of(effect)) + f" | {denied} |")
    return "\n".join(lines)


def workspace_instructions(layout: Layout, profiles: dict[str, Profile]) -> str:
    core = product_root() / "core"
    template = (core / "templates" / "workspace-AGENTS.md").read_text(encoding="utf-8")
    safety = (core / "safety.md").read_text(encoding="utf-8")
    safety = safety.split("\n", 1)[1].lstrip("\n")          # drop the file's own title
    org = layout.config.get("org", {}).get("name", "somesota")
    return (template.replace("{{SAFETY}}", safety.rstrip("\n")).replace("{{ROOT}}", str(layout.root))
            .replace("{{ORG}}", org).replace("{{TOOLS}}", tools_table(profiles)))


def write(path: Path, text: str, written: list[Path]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    written.append(path)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    parser.add_argument("--force", action="store_true",
                        help="replace a .claude/settings.json this command did not write")


def run(arguments: argparse.Namespace, layout: Layout) -> int:
    adapter = layout.config.get("adapter", {})
    assistant = adapter.get("assistant", "claude-code")
    if assistant != "claude-code":
        print(f"error: no adapter for {assistant!r} (available: claude-code)", file=sys.stderr)
        return 2
    profiles, problems = selected_profiles(layout)
    blocking = [problem for problem in problems if "[deny]" in problem or "not swappable" in problem]
    for problem in problems:
        print(f"{'error' if problem in blocking else 'warn '}: {problem}", file=sys.stderr)
    if blocking:
        return 1
    settings_path = layout.root / ".claude" / "settings.json"
    if settings_path.is_file() and not arguments.force:
        existing = json.loads(settings_path.read_text(encoding="utf-8"))
        if existing.get("_generated_by") not in {MARKER}:
            print(f"error: {settings_path} was not written by this command; merge it by hand or "
                  "use --force", file=sys.stderr)
            return 1
    written: list[Path] = []
    for folder in ("pirs", "reports"):                    # work that spans several cases
        (layout.root / folder).mkdir(exist_ok=True)
    claude = layout.root / ".claude"
    for folder in (claude / "agents", claude / "skills"):
        if folder.is_dir():
            shutil.rmtree(folder)
    references = reference_sources(layout)
    if (claude / "references").is_dir():
        shutil.rmtree(claude / "references")
    for name, path in references.items():
        text = resolve_references(path.read_text(encoding="utf-8"), name, references)
        write(claude / "references" / name, text, written)
    main_roles = []
    for name, source in role_sources(layout).items():
        text = resolve_references(build_role(layout, source, profiles), name, references)
        write(claude / "agents" / name, text, written)
        fields, _ = parse_front_matter(source.read_text(encoding="utf-8"))
        if fields.get("main") == "true":
            main_roles.append(fields["name"])
    if len(main_roles) > 1:
        print(f"error: several roles are marked `main: true`: {', '.join(main_roles)}", file=sys.stderr)
        return 1
    for path, internal in skill_sources(layout):
        name, text = build_skill(path, internal)
        text = text.replace(REFERENCE_PLACEHOLDER + "…", REFERENCE_FOLDER + "/…")
        write(claude / "skills" / name / "SKILL.md", text, written)
        references = path.parent / "references"
        if references.is_dir():
            shutil.copytree(references, claude / "skills" / name / "references", dirs_exist_ok=True)
    main_role = main_roles[0] if main_roles else None
    write(settings_path, json.dumps(settings(profiles, main_role), indent=2) + "\n", written)
    write(layout.root / ".mcp.json", json.dumps(mcp_config(layout, profiles), indent=2) + "\n", written)
    write(layout.root / "AGENTS.md", workspace_instructions(layout, profiles), written)
    write(layout.root / "CLAUDE.md", "@AGENTS.md\n", written)
    print(f"built the {assistant} adapter in {layout.root}: {len(written)} files, "
          f"{len(profiles)} tool slots filled")
    return 0
