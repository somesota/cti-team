"""RePythonNET in a container: start it for an analysis, stop it after, keep renamed or patched copies.

    cti-team repythonnet start [--timeout SECONDS]
                                             start the server and wait until it answers. Already
                                             running: nothing is done
    cti-team repythonnet stop [--force]      stop the server. Refused while a binary is loaded: its
                                             renames and patches live in the server's memory. Save
                                             and unload first, or --force to drop them
    cti-team repythonnet purge               delete the server's Docker volume: every upload and every
                                             binary it saved. Refused while the server runs. The copies
                                             kept in opencases/ are not in the volume: they stay
    cti-team repythonnet build [--source DIR]
                                             build the local image. Docker fetches
                                             SEKOIA-IO/RePythonNET-MCP at the pinned commit; with
                                             --source it uses your own checkout instead
    cti-team repythonnet save <case sha256> <server path>
                                             fetch the file that `pythonnet_save_binary` wrote
                                             (its `output_path`) and keep it as
                                             opencases/<case sha256>/repythonnet/<copy sha256>.zip
    cti-team repythonnet load <case sha256> <copy sha256>
                                             upload a kept copy to the server and print the path
                                             to give to `pythonnet_load_binary`
    cti-team repythonnet status              whether the server runs, and the copies kept, per case

The container has no outbound network and no published port: the workstation reaches it at its
own address. What it wrote (uploads, saved binaries) stays in its Docker volume across stops; what
is only loaded does not. Only `purge` deletes the volume, and only the analyst runs it: the guard
refuses it to the assistant.

A kept copy is a sample-derived program: it is never written as a plain file. It is stored like a
sample (zip, one entry named by its SHA256, password `infected`) and goes back to the server from
memory. Nothing here runs it. A <sha256> may be a unique prefix.
Exit code: 0 done, 1 failed, 2 wrong use.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from cti_team._lib import containers, opencases
from cti_team._lib import samplestore as store
from cti_team._lib import sessions as claims  # `sessions()` here lists the server's loaded binaries
from cti_team._lib.layout import Layout
from cti_team._lib.profiles import Profile, selected_profiles

TOOL_FOLDER = "repythonnet"                        # opencases/<case sha256>/repythonnet/
LOG_NAME = "saved.tsv"
SERVER_PROJECTS = "/data/pythonnet_projects/"      # the only folder the server lets a file be fetched from
MAX_BYTES = 512 * 1024 * 1024
TIMEOUT_SECONDS = 120
CONTAINER = "repythonnet-mcp"                      # and the compose project; a session adds its id
VOLUME = "pythonnet_projects"                      # in compose.yaml; Docker names it <project>_<this>
MCP_PORT = 8001                                    # the server's port in the container (its Dockerfile)
BUILD_COMPOSE = "compose.build.yaml"               # beside the compose file: how the image is built
DOCKER_SECONDS = 60

# What to do when the image is missing: said by `repythonnet start` and by `cti-team doctor`.
BUILD_HINT = ("the RePythonNET image is not built yet. Build it once: cti-team repythonnet build "
              "(fetches SEKOIA-IO/RePythonNET-MCP at the pinned commit)")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    actions = parser.add_subparsers(dest="action", required=True, metavar="<action>")
    starting = actions.add_parser("start", help="start the server and wait until it answers")
    starting.add_argument("--timeout", type=int, default=120, metavar="SECONDS",
                          help="how long to wait for the server (default 120)")
    stopping = actions.add_parser("stop", help="stop the server, unless a binary is still loaded")
    stopping.add_argument("--force", action="store_true", help="stop even if a binary is loaded: its unsaved "
                                                                "renames and patches are lost")
    actions.add_parser("purge", help="delete the server's Docker volume (uploads, saved binaries)")
    building = actions.add_parser("build", help="build the local image")
    building.add_argument("--source", metavar="DIR",
                          help="your checkout of SEKOIA-IO/RePythonNET-MCP at the pinned commit, instead of the fetch")
    saving = actions.add_parser("save", help="keep a copy saved by the server with its case")
    saving.add_argument("case")
    saving.add_argument("server_path", help="`output_path` answered by pythonnet_save_binary")
    loading = actions.add_parser("load", help="upload a kept copy back to the server")
    loading.add_argument("case")
    loading.add_argument("sha256")
    actions.add_parser("status", help="whether the server runs, and the copies kept, per case")


def server_profile(layout: Layout) -> Profile | None:
    profiles, _ = selected_profiles(layout)
    profile = profiles.get("dotnet")
    return profile if profile is not None and profile.setting(layout, "upload_url") else None


# The profile of the `dotnet` slot when cti-team starts its server (a [container] section), or None.
def container_profile(layout: Layout) -> Profile | None:
    profile = server_profile(layout)
    return profile if profile is not None and isinstance(profile.data.get("container"), dict) else None


def docker(*arguments: str, timeout: int = DOCKER_SECONDS) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=timeout)


# Whether the local image exists; None when docker itself does not answer.
def image_present(profile: Profile) -> bool | None:
    if not shutil.which("docker"):
        return None
    try:
        answer = docker("image", "inspect", "--format", "{{.Id}}", str(profile.data["container"]["image"]))
    except (OSError, subprocess.TimeoutExpired):
        return None
    return answer.returncode == 0


# The container of this session (`cti-team session`), or the workspace's one outside a session.
def container_name() -> str:
    return CONTAINER + claims.suffix()


# The volume of that container: a session has its own, deleted when the session ends.
def volume_name() -> str:
    return f"{container_name()}_{VOLUME}"


# Whether the container runs (it may not answer yet).
def running() -> bool:
    try:
        answer = docker("inspect", "--format", "{{.State.Running}}", container_name())
    except (OSError, subprocess.TimeoutExpired):
        return False
    return answer.returncode == 0 and answer.stdout.strip() == "true"


# Whether the server's volume exists; None when docker itself does not answer.
def volume_present() -> bool | None:
    try:
        return docker("volume", "inspect", "--format", "{{.Name}}", volume_name()).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return None


def compose(profile: Profile, environment: dict[str, str], *arguments: str,
            timeout: int = 300, capture: bool = True) -> subprocess.CompletedProcess:
    file = profile.folder / str(profile.data["container"]["compose"])
    arguments = tuple(str(file.with_name(word)) if word == BUILD_COMPOSE else word for word in arguments)
    name = container_name()
    return subprocess.run(["docker", "compose", "-f", str(file), "-p", name, *arguments], capture_output=capture,
                          text=True, timeout=timeout, env={**os.environ, "PYTHONNET_CONTAINER": name, **environment})


def last_log_lines(count: int = 15) -> str:
    try:
        answer = docker("logs", "--tail", str(count), container_name())
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (answer.stdout + answer.stderr).strip()


def mcp_answers(url: str) -> bool:
    from cti_team.doctor import list_http_tools

    try:
        return containers.listening(url) and bool(list_http_tools(url))
    except (OSError, ValueError):
        return False


def kept(layout: Layout, case: str) -> list[str]:
    folder = opencases.tool_folder(layout, case, TOOL_FOLDER)
    return sorted(path.stem for path in folder.glob("*.zip") if store.SHA256_NAME.match(path.stem))


# Copy SHA256 -> the file name it had on the server, from saved.tsv.
def names(layout: Layout, case: str) -> dict[str, str]:
    log = opencases.tool_folder(layout, case, TOOL_FOLDER) / LOG_NAME
    found = {}
    if log.is_file():
        for line in log.read_text(encoding="utf-8").splitlines()[1:]:
            fields = line.split("\t")
            if len(fields) >= 4:
                found[fields[1]] = fields[3]
    return found


# Names of the binaries still loaded in the server: their renames live in memory only.
#
# None when the slot is empty or the server does not answer.
def sessions(layout: Layout) -> list[str] | None:
    from cti_team.doctor import post_json

    profile = server_profile(layout)
    if profile is None:
        return None
    url, session = profile.setting(layout, "url"), None
    if not containers.listening(url):
        return None
    try:
        _, session = post_json(url, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "cti-team", "version": "0"}}}, None)
        post_json(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
        answer, _ = post_json(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "pythonnet_list_active_sessions", "arguments": {}}}, session)
        text = "".join(part.get("text", "") for part in (answer or {}).get("result", {}).get("content", []))
        sessions = json.loads(text).get("sessions", [])
    except (OSError, ValueError, AttributeError):
        return None
    return [f"{entry.get('analysis_id', '?')} ({Path(str(entry.get('binary', '?'))).name[:24]})"
            for entry in sessions if isinstance(entry, dict) and entry.get("status") == "active"]


# The same, as a reminder: empty when the server does not answer.
def loaded_sessions(layout: Layout) -> list[str]:
    return sessions(layout) or []


# Stop the server, unless a binary is still loaded. Returns (stopped, message).
#
# The server cannot say whether a loaded binary was renamed or patched, so a loaded one is enough
# to refuse: the analysis saves and unloads when it is done (the skill page repythonnet.md), and what is
# left is unfinished.
def stop(layout: Layout, profile: Profile, force: bool = False) -> tuple[bool, str]:
    if not running():
        compose(profile, {}, "down")                     # a stopped container may be left over
        return True, "nothing was running"
    loaded = sessions(layout)
    if loaded and not force:
        return False, (f"{len(loaded)} binary(ies) still loaded: {', '.join(loaded[:5])}. Renames and patches not "
                       "saved are lost at a stop: `pythonnet_save_binary`, then `cti-team repythonnet save "
                       "<case sha256> <output_path>`, then `pythonnet_unload_binary`. To drop them: "
                       "cti-team repythonnet stop --force")
    stopped = compose(profile, {}, "down")
    if stopped.returncode != 0:
        return False, f"the container did not stop: {stopped.stderr.strip()[-300:]}"
    if loaded:
        return True, f"the .NET server; {len(loaded)} loaded binary(ies) dropped (--force)"
    if loaded is None:
        return True, "the .NET server (it did not answer: no check of loaded binaries)"
    return True, "the .NET server (nothing was loaded)"


# Delete the server's volume: what it wrote, sample-derived programs in plain form. Returns (done, message).
#
# Refused while the server runs: a role may be working in it. The copies kept with the cases
# (opencases/<case sha256>/repythonnet/) are files of the workspace, not of the volume.
def purge(profile: Profile) -> tuple[bool, str]:
    if running():
        return False, "the .NET server is running: stop it first (cti-team repythonnet stop)"
    present = volume_present()
    if present is None:
        return False, "docker does not answer"
    if not present:
        compose(profile, {}, "down")                     # a stopped container may be left over
        return True, f"nothing to delete: no volume {volume_name()}"
    removed = compose(profile, {}, "down", "--volumes")
    if removed.returncode != 0 or volume_present():
        return False, f"the volume {volume_name()} was not deleted: {removed.stderr.strip()[-300:]}"
    return True, (f"the volume {volume_name()} (uploads and saved binaries of the server); the copies kept in "
                  "opencases/ stay")


def run_start(arguments: argparse.Namespace, layout: Layout, profile: Profile) -> int:
    url, upload_url = profile.setting(layout, "url"), profile.setting(layout, "upload_url")
    if mcp_answers(url):
        print(f"running at {url} (already started)")
        return 0
    try:
        address, network = containers.network_of(url, MCP_PORT, "RePythonNET")
    except containers.AddressError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if urllib.parse.urlparse(upload_url).netloc != urllib.parse.urlparse(url).netloc:
        print(f"error: `upload_url` ({upload_url}) must name the same address and port as `url` ({url})",
              file=sys.stderr)
        return 2
    present = image_present(profile)
    if present is None:
        print("error: docker does not answer", file=sys.stderr)
        return 1
    if not present:
        print(f"error: {BUILD_HINT}", file=sys.stderr)
        return 1
    environment = {"PYTHONNET_MCP_ADDRESS": address, "PYTHONNET_MCP_SUBNET": network}
    started = compose(profile, environment, "up", "-d", "--no-build")
    if started.returncode != 0:
        print(f"error: the container did not start:\n{started.stderr.strip()[-800:]}", file=sys.stderr)
        return 1
    begun = time.monotonic()
    while time.monotonic() - begun < arguments.timeout:
        if mcp_answers(url):
            print(f"running at {url} after {int(time.monotonic() - begun)} s")
            return 0
        if not running():
            print(f"FAIL  the server stopped before answering; its last lines:\n{last_log_lines()}", file=sys.stderr)
            return 1
        time.sleep(1)
    print(f"FAIL  no answer at {url} after {arguments.timeout} s; see `docker logs {container_name()}`, or stop it "
          "with `cti-team repythonnet stop`", file=sys.stderr)
    return 1


# The variables of a build: none for the fetch of the pinned commit, the checkout when one is given.
def build_environment(source: str | None) -> dict[str, str]:
    if not source:
        return {}
    folder = Path(source).expanduser().resolve()
    if not (folder / "server.py").is_file() or not (folder / "dll").is_dir():
        raise ValueError(f"{folder} is not a checkout of RePythonNET-MCP (no server.py and dll/)")
    return {"REPYTHONNET_SOURCE": str(folder)}


def run_build(arguments: argparse.Namespace, profile: Profile) -> int:
    try:
        environment = build_environment(arguments.source)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if not environment:
        print("fetching SEKOIA-IO/RePythonNET-MCP at the pinned commit")
    built = compose(profile, environment, "-f", BUILD_COMPOSE, "build", timeout=3600, capture=False)
    return 0 if built.returncode == 0 else 1


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=TIMEOUT_SECONDS) as response:
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"the file is larger than {MAX_BYTES // (1024 * 1024)} MB")
    return data


def upload(url: str, name: str, data: bytes) -> dict:
    boundary = uuid.uuid4().hex
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": f"multipart/form-data; boundary={boundary}"})
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        return json.loads(response.read().decode("utf-8"))


def run_save(arguments: argparse.Namespace, layout: Layout, profile: Profile) -> int:
    path = arguments.server_path
    if not path.startswith(SERVER_PROJECTS) or ".." in Path(path).parts or path.endswith("/"):
        print(f"error: give the `output_path` answered by pythonnet_save_binary (a file under {SERVER_PROJECTS})",
              file=sys.stderr)
        return 2
    try:
        case = opencases.resolve_case(layout, arguments.case)
    except store.StoreError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    base = profile.setting(layout, "upload_url").rsplit("/", 1)[0]
    try:
        data = fetch(f"{base}/download?{urllib.parse.urlencode({'path': path})}")
    except (OSError, ValueError) as error:
        detail = error.read().decode(errors="replace")[:200] if isinstance(error, urllib.error.HTTPError) else error
        print(f"FAIL  the server did not give {path}: {detail}", file=sys.stderr)
        return 1
    if not data:
        print(f"FAIL  {path} is empty", file=sys.stderr)
        return 1
    sha256 = store.sha256_of(data)
    folder = opencases.make_tool_folder(layout, case, TOOL_FOLDER)
    archive = folder / f"{sha256}.zip"
    relative = archive.relative_to(layout.root)
    if archive.is_file():
        print(f"known   {relative}")
        return 0
    # The bytes touch the disk only inside a private temporary folder, the time to be zipped.
    with tempfile.TemporaryDirectory(dir=folder) as work:
        staged = Path(work) / sha256
        staged.touch(mode=0o600)
        staged.write_bytes(data)
        try:
            store.write_zip(staged, archive, sha256)
        except store.StoreError as error:
            print(f"FAIL  {error}", file=sys.stderr)
            return 1
    log = folder / LOG_NAME
    if not log.is_file():
        log.write_text("saved_utc\tcopy_sha256\tsize\tserver_name\n", encoding="utf-8")
    with log.open("a", encoding="utf-8") as handle:
        name = "".join(char if char.isprintable() and char != "\t" else "_" for char in Path(path).name)
        handle.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\t{sha256}\t{len(data)}\t{name}\n")
    print(f"saved   {relative} ({len(data)} bytes, password `{store.PASSWORD}`)")
    return 0


def run_load(arguments: argparse.Namespace, layout: Layout, profile: Profile) -> int:
    try:
        case = opencases.resolve_case(layout, arguments.case)
    except store.StoreError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    matches = [name for name in kept(layout, case) if name.startswith(arguments.sha256.lower())]
    if len(matches) != 1:
        print(f"error: {len(matches)} kept copies of case {case[:12]}... match '{arguments.sha256}' "
              "(see `cti-team repythonnet status`)", file=sys.stderr)
        return 1
    sha256 = matches[0]
    try:
        data = store.read_zip_only(opencases.tool_folder(layout, case, TOOL_FOLDER), sha256)
        if store.sha256_of(data) != sha256:
            raise store.StoreError(f"{sha256[:12]}...: content does not hash to its name")
        answer = upload(profile.setting(layout, "upload_url"), sha256, data)
    except (store.StoreError, OSError, ValueError) as error:
        print(f"FAIL  {error}", file=sys.stderr)
        return 1
    if "path" not in answer:
        print(f"FAIL  the server refused the upload: {str(answer)[:200]}", file=sys.stderr)
        return 1
    print(f"loaded  {sha256}\n        pythonnet_load_binary with binary_path={answer['path']}")
    return 0


def run_status(layout: Layout) -> int:
    profile = container_profile(layout)
    if profile is not None:
        url, loaded = profile.setting(layout, "url"), sessions(layout)
        if loaded is not None:
            print(f"server    running at {url}, {len(loaded)} binary(ies) loaded"
                  + (f": {', '.join(loaded[:5])}" if loaded else ""))
        else:
            print("server    " + ("starting, not answering yet" if running() else
                                  "stopped (cti-team repythonnet start)"))
        kept_volume = f"{volume_name()} (uploads and saved binaries; cti-team repythonnet purge deletes it)"
        print("volume    " + {True: kept_volume, False: "none", None: "docker does not answer"}[volume_present()])
    total = 0
    for case in opencases.cases(layout):
        copies, known = kept(layout, case), names(layout, case)
        if copies:
            total += len(copies)
            print(f"case {case}")
            for sha256 in copies:
                print(f"  {sha256}  {known.get(sha256, '')}")
    print(f"kept      {total} in {opencases.root(layout)}/<case>/{TOOL_FOLDER}/")
    return 0


def run(arguments: argparse.Namespace, layout: Layout) -> int:
    if arguments.action == "status":
        return run_status(layout)
    profile = server_profile(layout)
    if profile is None:
        print("error: the `dotnet` slot of this workspace is not filled by a server with an `upload_url` "
              "(see [tools] in cti-team.toml, and `cti-team doctor`)", file=sys.stderr)
        return 2
    if arguments.action in ("start", "stop", "build", "purge"):
        if not isinstance(profile.data.get("container"), dict):
            print(f"error: `{profile.name}` is not a server that cti-team starts (no [container] in its profile)",
                  file=sys.stderr)
            return 2
        if not shutil.which("docker"):
            print("error: docker is not found", file=sys.stderr)
            return 1
        try:
            if arguments.action == "start":
                return run_start(arguments, layout, profile)
            if arguments.action == "build":
                return run_build(arguments, profile)
            if arguments.action == "purge":
                done, message = purge(profile)
                print(f"{'deleted ' if done else 'REFUSED '} {message}")
                return 0 if done else 1
            stopped, message = stop(layout, profile, arguments.force)
            print(f"{'stopped ' if stopped else 'REFUSED '} {message}")
            return 0 if stopped else 1
        except subprocess.TimeoutExpired as error:
            print(f"error: docker did not answer in time ({' '.join(map(str, error.cmd[:3]))})", file=sys.stderr)
            return 1
    os.umask(0o027)
    return run_save(arguments, layout, profile) if arguments.action == "save" else run_load(arguments, layout, profile)
