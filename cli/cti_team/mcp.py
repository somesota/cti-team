"""Start the MCP server of an integration with its keys taken from the workspace `secrets/cti-team.env`.

    cti-team mcp <integration>

The assistant's tool configuration calls this instead of the server itself, so no secret is ever
written in a configuration file and nothing but this command reads that file.
"""

from __future__ import annotations

import argparse
import os
import sys

from cti_team._lib.layout import Layout
from cti_team._lib.profiles import ProfileError, selected_profiles
from cti_team.hunt import load_keys


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    parser.add_argument("integration")


def run(arguments: argparse.Namespace, layout: Layout) -> int:
    profiles, _ = selected_profiles(layout)
    profile = next((p for p in profiles.values() if p.name == arguments.integration), None)
    if profile is None:
        print(f"error: {arguments.integration!r} fills no slot of this workspace", file=sys.stderr)
        return 2
    if profile.transport != "stdio":
        print(f"error: {profile.name} is reached by URL, there is nothing to start", file=sys.stderr)
        return 2
    command = [str(word).replace("{integration}", str(profile.folder))
               for word in profile.setting(layout, "command", [])]
    if not command:
        print(f"error: no launch command for {profile.name}; set it in cti-team.toml:\n"
              f"  [tools.{profile.name}]\n  command = [\"program\", \"argument\"]", file=sys.stderr)
        return 2
    wanted = set(profile.data["mcp"].get("env", []))
    before = dict(os.environ)
    load_keys(layout)
    for name in list(os.environ):
        if name not in before and name not in wanted:
            del os.environ[name]          # the server gets only the keys its profile names
    try:
        os.execvp(command[0], command)
    except OSError as error:
        raise ProfileError(f"cannot start {profile.name}: {error}") from error
    return 0
