"""Ghidra headless in a container: open one program at a time for the native reverse-engineering tool.

    cti-team ghidra open <sha256> [--case <case sha256>] [--raw LANGUAGE [--base 0x...]]
                         [--no-wait] [--timeout SECONDS]
                                             serve the open copy samples/open/<sha256> over MCP. The
                                             first time it is imported and analysed; later the saved
                                             program is reopened. A program already open is saved and
                                             closed first. --case: the case a payload or an artifact
                                             is studied for (default: the program is its own case)
    cti-team ghidra close                    save the open program and stop the server
    cti-team ghidra status                   what is open, which programs have a project, per case
    cti-team ghidra build [--ghidra DIR --extension DIR] [--jdk-image IMAGE]
                                             build the local image. It downloads the pinned Ghidra
                                             and GhidrAssistMCP releases and checks their SHA-256;
                                             with the two folders it uses your own copies instead

Only for a workspace whose `native` slot is filled by a profile with a [container] section
(`ghidra-headless`). Static only: Ghidra reads the file, nothing runs it. The container has no
outbound network and no published port (the workstation reaches it at its own address), gets that
one file read-only and can write nothing but the Ghidra projects of its case: one per program,
in opencases/<case sha256>/ghidra/, kept until the analyst deletes them.

A <sha256> may be a unique prefix. Exit code: 0 done, 1 failed, 2 wrong use.
"""

from __future__ import annotations

import argparse
import getpass
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from cti_team._lib import containers, opencases, sessions
from cti_team._lib import samplestore as store
from cti_team._lib.layout import Layout
from cti_team._lib.profiles import Profile, selected_profiles

CONTAINER = "cti-team-ghidra"                      # and the compose project; a session adds its id
DONE_FILE = "/tmp/cti-team-ghidra-done"            # the same path as in container/entrypoint.sh
LANGUAGE = re.compile(r"^[A-Za-z0-9_.-]+(:[A-Za-z0-9_.-]+){2,3}$")      # x86:LE:64:default
ADDRESS = re.compile(r"^0x[0-9a-fA-F]{1,16}$")
MCP_PORT = 8080                                    # the server's port in the container (entrypoint.sh)
CLOSE_SECONDS = 150
DOCKER_SECONDS = 60


# What to do when the image is missing: said by `ghidra open` and by `cti-team doctor`.
LOCAL_COMPOSE = "compose.local.yaml"                # beside the compose file: build from local folders


# A build request that cannot be served: the message says why.
class GhidraError(Exception):
    pass


BUILD_HINT = ("the Ghidra image is not built yet. Build it once: cti-team ghidra build "
              "(downloads Ghidra and GhidrAssistMCP, about 600 MB)")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    actions = parser.add_subparsers(dest="action", required=True, metavar="<action>")
    opening = actions.add_parser("open", help="serve one open sample over MCP")
    opening.add_argument("sha256")
    opening.add_argument("--case", metavar="SHA256",
                         help="the case this program is studied for (default: itself)")
    opening.add_argument("--raw", metavar="LANGUAGE",
                         help="load the file as plain bytes in this Ghidra language (x86:LE:64:default)")
    opening.add_argument("--base", metavar="0x...", help="base address of a raw blob")
    opening.add_argument("--no-wait", action="store_true", help="return before the analysis is done")
    opening.add_argument("--timeout", type=int, default=1800, metavar="SECONDS",
                         help="how long to wait for the analysis (default 1800)")
    actions.add_parser("close", help="save the open program and stop the server")
    actions.add_parser("status", help="what is open, which programs have a project")
    building = actions.add_parser("build", help="build the local image")
    building.add_argument("--ghidra", metavar="DIR", help="your Ghidra release folder, instead of the download")
    building.add_argument("--extension", metavar="DIR",
                          help="your extracted GhidrAssistMCP folder (it holds extension.properties)")
    building.add_argument("--jdk-image", metavar="IMAGE", help="base image, for a Ghidra that needs another Java")


def container_profile(layout: Layout) -> Profile | None:
    profiles, _ = selected_profiles(layout)
    profile = profiles.get("native")
    return profile if profile is not None and isinstance(profile.data.get("container"), dict) else None


# A value of the profile's [container] table, overridden by cti-team.toml [tools.<name>].
def container_setting(layout: Layout, profile: Profile, key: str) -> str:
    override = layout.config.get("tools", {}).get(profile.name, {})
    if isinstance(override, dict) and key in override:
        return str(override[key])
    return str(profile.data["container"][key])


TOOL_FOLDER = "ghidra"                             # opencases/<case sha256>/ghidra/


def projects_folder(layout: Layout, case: str) -> Path:
    return opencases.tool_folder(layout, case, TOOL_FOLDER)


# Whether the program was imported before: its own project names it in its plain-text index.
#
# The same test as in container/entrypoint.sh, which is the one that decides.
def has_project(layout: Layout, case: str, sha256: str) -> bool:
    index = projects_folder(layout, case) / f"{sha256}.rep" / "idata" / "~index.dat"
    return index.is_file() and f":{sha256}:" in index.read_text(encoding="utf-8", errors="replace")


# SHA256 of every program of a case that has a project (one project per program).
def project_programs(layout: Layout, case: str) -> list[str]:
    folder = projects_folder(layout, case)
    return sorted(path.stem for path in folder.glob("*.gpr") if has_project(layout, case, path.stem))


# The cases that already hold a project of this program.
def cases_of(layout: Layout, sha256: str) -> list[str]:
    return [case for case in opencases.cases(layout) if has_project(layout, case, sha256)]


def docker(*arguments: str, timeout: int = DOCKER_SECONDS) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=timeout)


# The container of this session (`cti-team session`), or the workspace's one outside a session.
def container_name() -> str:
    return CONTAINER + sessions.suffix()


# Whether the local image exists; None when docker itself does not answer.
def image_present(profile: Profile) -> bool | None:
    if not shutil.which("docker"):
        return None
    try:
        answer = docker("image", "inspect", "--format", "{{.Id}}", str(profile.data["container"]["image"]))
    except (OSError, subprocess.TimeoutExpired):
        return None
    return answer.returncode == 0


# The program the running container serves, or None when it is not running.
def open_program() -> str | None:
    try:
        answer = docker("inspect", "--format",
                        "{{.State.Running}}{{range .Config.Env}}\n{{.}}{{end}}", container_name())
    except (OSError, subprocess.TimeoutExpired):
        return None
    lines = answer.stdout.splitlines()
    if answer.returncode != 0 or not lines or lines[0] != "true":
        return None
    for line in lines[1:]:
        if line.startswith("GHIDRA_PROGRAM="):
            return line.split("=", 1)[1]
    return ""


def compose(profile: Profile, environment: dict[str, str], *arguments: str,
            timeout: int = 300, capture: bool = True) -> subprocess.CompletedProcess:
    file = profile.folder / str(profile.data["container"]["compose"])
    arguments = tuple(str(file.with_name(word)) if word == LOCAL_COMPOSE else word for word in arguments)
    name = container_name()
    return subprocess.run(["docker", "compose", "-f", str(file), "-p", name, *arguments], capture_output=capture,
                          text=True, timeout=timeout, env={**os.environ, "GHIDRA_CONTAINER": name, **environment})


def last_log_lines(count: int = 15) -> str:
    try:
        answer = docker("logs", "--tail", str(count), container_name())
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (answer.stdout + answer.stderr).strip()


# Save and stop. Returns (clean, message).
def close(profile: Profile) -> tuple[bool, str]:
    program = open_program()
    if program is None:
        compose(profile, {}, "down")                     # a stopped container may be left over
        return True, "nothing was open"
    docker("exec", container_name(), "touch", DONE_FILE)        # the server saves and ends when it sees it
    deadline = time.monotonic() + CLOSE_SECONDS
    while time.monotonic() < deadline and open_program() is not None:
        time.sleep(1)
    clean = open_program() is None
    if clean:
        try:
            code = docker("inspect", "--format", "{{.State.ExitCode}}", container_name()).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            code = "?"
        clean = code == "0"
        message = f"saved and closed {program[:12]}..." if clean else \
            f"{program[:12]}... ended with exit code {code}: its last changes may not be saved"
    else:
        message = f"{program[:12]}... did not close in {CLOSE_SECONDS} s: stopped, its last changes may not be saved"
    compose(profile, {}, "down")
    return clean, message


def mcp_answers(url: str) -> bool:
    from cti_team.doctor import list_http_tools

    try:
        return bool(list_http_tools(url))
    except (OSError, ValueError):
        return False


def run_open(arguments: argparse.Namespace, layout: Layout, profile: Profile) -> int:
    if arguments.raw and not LANGUAGE.match(arguments.raw):
        print(f"error: --raw wants a Ghidra language id like x86:LE:64:default, not {arguments.raw!r}",
              file=sys.stderr)
        return 2
    if arguments.base and not (arguments.raw and ADDRESS.match(arguments.base)):
        print("error: --base wants a hexadecimal address (0x...) and goes with --raw", file=sys.stderr)
        return 2
    try:
        sha256 = store.resolve(layout.samples, arguments.sha256)
    except store.StoreError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    try:
        if arguments.case:
            case = opencases.resolve_case(layout, arguments.case)
        else:
            holding = cases_of(layout, sha256)
            if len(holding) > 1:
                print(f"error: {sha256[:12]}... has a project in {len(holding)} cases "
                      f"({', '.join(name[:12] for name in holding)}): say which with --case", file=sys.stderr)
                return 2
            case = holding[0] if holding else sha256
    except store.StoreError as error:
        print(f"error: --case: {error}", file=sys.stderr)
        return 1
    sample = store.open_path(layout.samples, sha256)
    if not sample.is_file() or sample.is_symlink():
        print(f"error: no open copy of {sha256[:12]}...; run: cti-team sample open {sha256}", file=sys.stderr)
        return 1
    present = image_present(profile)
    if present is None:
        print("error: docker does not answer", file=sys.stderr)
        return 1
    if not present:
        print(f"error: {BUILD_HINT}", file=sys.stderr)
        return 1
    url = profile.setting(layout, "url")
    try:
        address, network = containers.network_of(url, MCP_PORT, "Ghidra")
    except containers.AddressError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    current = open_program()
    if current == sha256:
        if arguments.no_wait or mcp_answers(url):
            print(f"open    {sha256} (already open)")
            return 0
    elif current is not None:
        clean, message = close(profile)
        print(f"{'closed ' if clean else 'WARN   '} {message}")
    known = has_project(layout, case, sha256)
    if known and arguments.raw:
        print(f"note    {sha256[:12]}... has a project: --raw is ignored (it applies at import)")
    if current != sha256:
        projects = opencases.make_tool_folder(layout, case, TOOL_FOLDER)
        environment = {
            "GHIDRA_PROGRAM": sha256, "GHIDRA_SAMPLE": str(sample), "GHIDRA_PROJECTS": str(projects),
            "GHIDRA_UID": str(os.getuid()), "GHIDRA_GID": str(os.getgid()),
            "GHIDRA_OWNER": re.sub(r"[^A-Za-z0-9_.-]", "_", getpass.getuser()) or "analyst",
            "GHIDRA_LANGUAGE": arguments.raw or "", "GHIDRA_BASE": arguments.base or "",
            "GHIDRA_MCP_ADDRESS": address, "GHIDRA_MCP_SUBNET": network,
            "GHIDRA_MEM_LIMIT": container_setting(layout, profile, "memory"),
            "GHIDRA_MAXMEM": container_setting(layout, profile, "heap"),
            "GHIDRA_CPUS": container_setting(layout, profile, "cpus"),
        }
        started = compose(profile, environment, "up", "-d", "--force-recreate", "--no-build")
        if started.returncode != 0:
            print(f"error: the container did not start:\n{started.stderr.strip()[-800:]}", file=sys.stderr)
            return 1
    action = "reopening" if known else "importing and analysing"
    where = "" if case == sha256 else f" (case {case[:12]}...)"
    if arguments.no_wait:
        print(f"started {sha256}{where} ({action}; the tools answer when it is done)")
        return 0
    print(f"wait    {action} {sha256[:12]}...{where}", flush=True)
    begun = time.monotonic()
    while time.monotonic() - begun < arguments.timeout:
        if mcp_answers(url):
            print(f"open    {sha256} at {url} after {int(time.monotonic() - begun)} s")
            return 0
        if open_program() is None:
            print(f"FAIL  Ghidra stopped before serving {sha256[:12]}...; its last lines:\n{last_log_lines()}",
                  file=sys.stderr)
            return 1
        time.sleep(2)
    print(f"FAIL  still analysing after {arguments.timeout} s; it goes on in the background: check with "
          "`cti-team ghidra status`, or stop it with `cti-team ghidra close`", file=sys.stderr)
    return 1


def run_status(layout: Layout, profile: Profile) -> int:
    url = profile.setting(layout, "url")
    program = open_program()
    if program is None:
        print("open      nothing")
    else:
        print(f"open      {program} ({'serving at ' + url if mcp_answers(url) else 'analysing, not serving yet'})")
    kept = {case: project_programs(layout, case) for case in opencases.cases(layout)}
    kept = {case: programs for case, programs in kept.items() if programs}
    print(f"projects  {sum(map(len, kept.values()))} in {opencases.root(layout)}/<case>/{TOOL_FOLDER}/")
    for case, programs in kept.items():
        print(f"  case {case[:12]}...: " + ", ".join(
            "itself" if name == case else name[:12] + "..." for name in programs))
    present = image_present(profile)
    print(f"image     {profile.data['container']['image']}: "
          + {True: "built", False: "not built (cti-team ghidra build)", None: "docker does not answer"}[present])
    return 0


# The compose arguments and variables of a build: the download by default, local folders when given.
def build_plan(arguments: argparse.Namespace) -> tuple[list[str], dict[str, str]]:
    environment = {"GHIDRA_JDK_IMAGE": arguments.jdk_image} if arguments.jdk_image else {}
    if not arguments.ghidra and not arguments.extension:
        return ["build"], environment
    if not arguments.ghidra or not arguments.extension:
        raise GhidraError("give --ghidra and --extension together, or neither to download both")
    ghidra, extension = (Path(folder).expanduser().resolve() for folder in (arguments.ghidra, arguments.extension))
    if not (ghidra / "support" / "analyzeHeadless").is_file():
        raise GhidraError(f"{ghidra} is not a Ghidra release folder (no support/analyzeHeadless)")
    if not (extension / "extension.properties").is_file() or not (extension / "ghidra_scripts").is_dir():
        raise GhidraError(f"{extension} is not an extracted GhidrAssistMCP folder (no extension.properties)")
    environment |= {"GHIDRA_INSTALL_DIR": str(ghidra), "GHIDRASSISTMCP_DIR": str(extension)}
    return ["-f", LOCAL_COMPOSE, "build"], environment


def run_build(arguments: argparse.Namespace, profile: Profile) -> int:
    try:
        words, environment = build_plan(arguments)
    except GhidraError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if words == ["build"]:
        print("downloading the pinned Ghidra and GhidrAssistMCP releases (about 600 MB, checked by SHA-256)")
    built = compose(profile, environment, *words, timeout=3600, capture=False)
    return 0 if built.returncode == 0 else 1


def run(arguments: argparse.Namespace, layout: Layout) -> int:
    profile = container_profile(layout)
    if profile is None:
        print("error: the `native` slot of this workspace is not filled by `ghidra-headless` (see [tools] "
              "in cti-team.toml, and `cti-team doctor`)", file=sys.stderr)
        return 2
    if not shutil.which("docker"):
        print("error: docker is not found", file=sys.stderr)
        return 1
    try:
        if arguments.action == "open":
            return run_open(arguments, layout, profile)
        if arguments.action == "build":
            return run_build(arguments, profile)
        if arguments.action == "status":
            return run_status(layout, profile)
        clean, message = close(profile)
        print(f"{'closed ' if clean else 'WARN   '} {message}")
        return 0 if clean else 1
    except subprocess.TimeoutExpired as error:
        print(f"error: docker did not answer in time ({' '.join(map(str, error.cmd[:3]))})", file=sys.stderr)
        return 1
