# Tool slots and integration profiles: which product fills which slot in a workspace.

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from cti_team._lib.layout import Layout, product_root

# What a tool does, stated by the profile for every tool of the server. A tool the profile does
# not name is given to no role: an upgrade of the server exposes nothing by itself.
#   static   reads the target or the tool's own data; changes nothing that is kept
#   writes   changes the tool's database, a file of the workspace or a remote service; runs nothing
#   admin    manages projects or deletes: given to a role only when the role names the tool
#   runs     runs code or the target (Rule 0): always denied
#   fetches  contacts a host chosen at call time (Rule 1): always denied
EFFECTS = ("static", "writes", "admin", "runs", "fetches")
DENIED_EFFECTS = ("runs", "fetches")


# A slot or a profile is unusable: the message says which and why.
class ProfileError(Exception):
    pass


@dataclass(frozen=True)
class Profile:
    name: str
    slot: str
    folder: Path
    data: dict

    @property
    def server(self) -> str:
        return self.data["mcp"]["server"]

    @property
    def transport(self) -> str:
        return self.data["mcp"]["transport"]

    # Tool name -> effect class, for every tool the profile classifies.
    @property
    def effects(self) -> dict[str, str]:
        return {name: effect for effect in EFFECTS for name in self.data.get("tools", {}).get(effect, [])}

    def tools_of(self, *effects: str) -> list[str]:
        return [name for effect in effects for name in self.data.get("tools", {}).get(effect, [])]

    @property
    def denied_tools(self) -> list[str]:
        return self.tools_of(*DENIED_EFFECTS)

    # The tool names a role asks for: effect classes (`static`, `writes`) and single tool names.
    #
    # Refused: `all`, a denied class or tool, and a tool the profile does not classify.
    def expand(self, wanted, role: str) -> list[str]:
        if not isinstance(wanted, list):
            raise ProfileError(f"role {role}: slot {self.slot} asks for {wanted!r}; give a list of effect "
                               "classes (static, writes) and tool names")
        effects, names = self.effects, []
        for item in wanted:
            if item in DENIED_EFFECTS or effects.get(item) in DENIED_EFFECTS:
                raise ProfileError(f"role {role}: '{item}' of {self.name} is denied ({self.data['deny']['reason']})")
            if item in EFFECTS:
                names += self.tools_of(item)
            elif item in effects:
                names.append(item)
            else:
                raise ProfileError(f"role {role}: {self.name} does not classify a tool named '{item}' "
                                   "(add it to [tools] in the profile, with its effect)")
        return list(dict.fromkeys(names))

    # Whether a `writes` tool runs without a question ("allow") or after one ("ask"). A profile of a
    # shared platform (sample repository, CTI platform) sets `[permissions] writes = "ask"`.
    @property
    def writes_permission(self) -> str:
        return self.data.get("permissions", {}).get("writes", "allow")

    # The `writes` tools of a shared platform that only read it (a query
    # changes nothing): `[permissions] reads = [...]`. They never ask.
    @property
    def reads_without_asking(self) -> list[str]:
        return list(self.data.get("permissions", {}).get("reads", []))

    @property
    def required_tools(self) -> list[str]:
        return list(self.data.get("doctor", {}).get("required_tools", []))

    def usage(self) -> str:
        path = self.folder / "usage.md"
        return path.read_text(encoding="utf-8") if path.is_file() else ""

    # A value of the profile's [mcp] table, overridden by cti-team.toml [tools.<name>]. In a session
    # started by `cti-team session`, a url names the address that session claimed for the tool;
    # `session=False` gives the workspace's own value (what `.mcp.json` holds).
    def setting(self, layout: Layout, key: str, default=None, session: bool = True):
        override = layout.config.get("tools", {}).get(self.name, {})
        value = override[key] if isinstance(override, dict) and key in override else self.data["mcp"].get(key, default)
        if session and key in ("url", "upload_url"):
            from cti_team._lib import sessions

            return sessions.with_address(self.name, value)
        return value


def load_slots() -> dict[str, dict]:
    return tomllib.loads((product_root() / "core" / "slots.toml").read_text(encoding="utf-8"))


def find_profile_folder(layout: Layout, name: str) -> Path:
    for base in (layout.root / "overrides" / "integrations", product_root() / "integrations"):
        if (base / name / "profile.toml").is_file():
            return base / name
    raise ProfileError(f"no integration profile named {name!r} (looked in overrides/integrations/ "
                       "and in the product)")


def load_profile(layout: Layout, name: str, slot: str) -> Profile:
    folder = find_profile_folder(layout, name)
    data = tomllib.loads((folder / "profile.toml").read_text(encoding="utf-8"))
    if data.get("slot") != slot:
        raise ProfileError(f"profile {name!r} fills the slot {data.get('slot')!r}, not {slot!r}")
    if "mcp" not in data or "server" not in data["mcp"] or "transport" not in data["mcp"]:
        raise ProfileError(f"profile {name!r}: [mcp] needs `server` and `transport`")
    deny = data.get("deny")
    if not isinstance(deny, dict) or not str(deny.get("reason", "")).strip():
        raise ProfileError(f"profile {name!r}: a [deny] section with a `reason` is required (Rule 0: say why "
                           "the `runs` and `fetches` tools are denied, or why the tool has none)")
    if "tools" in deny:
        raise ProfileError(f"profile {name!r}: [deny] tools is no longer read; list them under [tools] "
                           "`runs` (runs code) or `fetches` (contacts a host), the deny list is derived")
    tools = data.get("tools")
    if not isinstance(tools, dict) or not tools.get("static"):
        raise ProfileError(f"profile {name!r}: a [tools] section is required, with every tool of the server "
                           f"under one effect: {', '.join(EFFECTS)}")
    unknown = sorted(set(tools) - set(EFFECTS))
    if unknown:
        raise ProfileError(f"profile {name!r}: [tools] has unknown effect(s) {', '.join(unknown)}")
    listed = [tool for effect in EFFECTS for tool in tools.get(effect, [])]
    twice = sorted({tool for tool in listed if listed.count(tool) > 1})
    if twice:
        raise ProfileError(f"profile {name!r}: classified under two effects: {', '.join(twice)}")
    profile = Profile(name=name, slot=slot, folder=folder, data=data)
    usable_effects = ("static", "writes", "admin")
    unusable = [tool for tool in profile.required_tools if profile.effects.get(tool) not in usable_effects]
    if unusable:
        raise ProfileError(f"profile {name!r}: required tool(s) not classified as usable: {', '.join(unusable)}")
    return profile


# Slot -> profile for the workspace, and the problems found (missing or invalid).
def selected_profiles(layout: Layout) -> tuple[dict[str, Profile], list[str]]:
    chosen = layout.config.get("tools", {})
    profiles, problems = {}, []
    for slot, definition in load_slots().items():
        name = chosen.get(slot, definition.get("default"))
        if not name or name == "none":
            if definition.get("required"):
                problems.append(f"slot {slot}: required, none selected")
            continue
        if not definition.get("swappable") and name != definition.get("default"):
            problems.append(f"slot {slot}: fixed to {definition.get('default')!r}, not swappable")
            continue
        try:
            profiles[slot] = load_profile(layout, name, slot)
        except ProfileError as error:
            problems.append(f"slot {slot}: {error}")
    return profiles, problems
