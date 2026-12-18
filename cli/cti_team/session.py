"""Start an assistant session that has its own reverse-engineering containers.

    cti-team session [-- <assistant options>]
                                             start the assistant in the workspace. The session claims
                                             a free address for each container tool (Ghidra,
                                             RePythonNET): its roles start their own containers there,
                                             and never share one with another session
    cti-team session --list                  the sessions running now, their addresses and open samples

Two sessions started the usual way read the same `.mcp.json` and reach the same container: when both
reverse at once, one closes the program of the other. Start each parallel session with this command.
A session started the usual way keeps the workspace's own addresses, as before.

What a session owns, by its id: the addresses it claimed, its containers (their names end with the
id), the samples it opened (`cti-team sample close --all` closes those only). When the assistant
ends, whatever the session left is cleaned: a program still open in Ghidra is saved and closed, the
.NET server is stopped and its volume deleted (the copies kept in opencases/ stay), the claim is
released. A session that died without this is cleaned by the next one that reads the registry.

Exit code: the assistant's own; 1 failed before it started; 2 wrong use.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys

from cti_team._lib import containers, sessions
from cti_team._lib.layout import Layout
from cti_team._lib.profiles import Profile, selected_profiles

ASSISTANT = "claude"                       # the command of the claude-code adapter


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    parser.add_argument("--list", action="store_true", help="the sessions running now")
    parser.add_argument("words", nargs=argparse.REMAINDER, metavar="-- <assistant options>")


def needs_layout(arguments: argparse.Namespace) -> bool:
    return not arguments.list


# The tools cti-team starts in a container for this workspace: name -> profile.
def container_tools(layout: Layout) -> dict[str, Profile]:
    profiles, _ = selected_profiles(layout)
    return {profile.name: profile for profile in profiles.values()
            if profile.transport == "http" and isinstance(profile.data.get("container"), dict)}


def run_list() -> int:
    claims = sessions.live()
    print(f"sessions  {len(claims)} running")
    for claim in claims:
        places = ", ".join(f"{tool} at {address}" for tool, address in claim.get("addresses", {}).items())
        print(f"  {claim['id']}  pid {claim.get('pid')}  {claim.get('workspace')}  {places or 'no container tool'}"
              f"  {len(claim.get('opened', []))} open sample(s)")
    return 0


# Stop and delete what the session left in Docker. Never raises: the claim is released whatever happens.
def clean(layout: Layout, tools: dict[str, Profile]) -> None:
    from cti_team import ghidra, repythonnet

    try:
        native = ghidra.container_profile(layout)
        if native is not None and native.name in tools:
            clean_end, message = ghidra.close(native)
            if message != "nothing was open":
                print(f"{'closed ' if clean_end else 'WARN   '} native tool: {message}")
        dotnet = repythonnet.container_profile(layout)
        if dotnet is not None and dotnet.name in tools:
            stopped, message = repythonnet.stop(layout, dotnet, force=True)
            if message != "nothing was running":
                print(f"{'stopped ' if stopped else 'WARN   '} {message}")
            done, message = repythonnet.purge(dotnet)
            if not message.startswith("nothing to delete"):
                print(f"{'deleted ' if done else 'WARN   '} {message}")
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"WARN    the session's containers were not cleaned ({error}): see `docker ps`", file=sys.stderr)


def run(arguments: argparse.Namespace, layout: Layout | None) -> int:
    if arguments.list:
        return run_list()
    if sessions.current_id() is not None:
        print("error: this is already a session started by `cti-team session`", file=sys.stderr)
        return 2
    assistant = layout.config.get("adapter", {}).get("assistant", "claude-code")
    if assistant != "claude-code":
        print(f"error: `cti-team session` starts the claude-code assistant, not {assistant!r}", file=sys.stderr)
        return 2
    if not shutil.which(ASSISTANT):
        print(f"error: {ASSISTANT} is not found", file=sys.stderr)
        return 1
    from cti_team import build

    profiles, _ = selected_profiles(layout)
    tools = container_tools(layout)
    bases = {name: profile.setting(layout, "url", session=False) for name, profile in tools.items()}
    pool = str(layout.config.get("sessions", {}).get("range", sessions.RANGE))
    try:
        with sessions.locked():
            claim = sessions.allocate(layout.root, bases, containers.taken_networks(), pool)
    except (sessions.SessionError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    session = claim["id"]
    os.environ[sessions.ENV] = session                 # this process and the assistant: both are the session
    try:
        config = sessions.mcp_path(session)
        config.write_text(json.dumps(build.mcp_config(layout, profiles, session=True), indent=2) + "\n",
                          encoding="utf-8")
        places = ", ".join(f"{tool} at {address}" for tool, address in claim["addresses"].items())
        print(f"session {session}: {places or 'no container tool in this workspace'}", flush=True)
        words = arguments.words[1:] if arguments.words[:1] == ["--"] else arguments.words
        command = [ASSISTANT, "--strict-mcp-config", "--mcp-config", str(config), *words]
        # Ctrl-C belongs to the assistant (it cancels a turn): this process only waits for the end.
        previous = signal.signal(signal.SIGINT, lambda *_: None)
        try:
            code = subprocess.call(command, cwd=layout.root)
        finally:
            signal.signal(signal.SIGINT, previous)
        return code
    except OSError as error:
        print(f"error: the assistant did not start ({error})", file=sys.stderr)
        return 1
    finally:
        clean(layout, tools)
        sessions.release(session)
        print(f"session {session} ended: its addresses are free")
