"""Check that the lab is ready: the workspace, the safety barrier, and the tools.

    cti-team doctor [--offline] [--preflight]

Read-only. One line per check: `ok`, `warn` or `FAIL`, with the evidence and, for a failure,
what to do. Exit code 1 when a check failed. `--offline` skips every network check.

`--preflight` is the form the assistant's session runs when it starts: the same table, with how
to read it, and exit code 0 so that the table always reaches the session.

A tool server is asked only for the list of its tools. Nothing is loaded, opened or analysed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import stat
import urllib.error
import urllib.request
from pathlib import Path

from cti_team._lib import samplestore
from cti_team._lib.layout import CONFIG_NAME, KEYS_FILE, Layout, product_root
from cti_team._lib.profiles import Profile, load_slots, selected_profiles

TIMEOUT_SECONDS = 6


class Report:
    def __init__(self) -> None:
        self.failures = 0
        self.warnings = 0

    def line(self, level: str, check: str, evidence: str) -> None:
        if level == "FAIL":
            self.failures += 1
        if level == "warn":
            self.warnings += 1
        print(f"{level:<5} {check:<28} {evidence}")


# Mount point and options of the filesystem holding `path` (from /proc/self/mountinfo).
def mount_options(path: Path) -> tuple[str, set[str]]:
    best, options = "", set()
    resolved = str(path.resolve())
    try:
        lines = Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
    except OSError:
        return "", set()
    for line in lines:
        fields = line.split()
        mount_point = fields[4].replace("\\040", " ")
        inside = resolved == mount_point or resolved.startswith(mount_point.rstrip("/") + "/")
        if inside and len(mount_point) >= len(best):
            best, options = mount_point, set(fields[5].split(","))
    return best, options


def check_workspace(layout: Layout, report: Report) -> None:
    report.line("ok", "workspace", str(layout.root))
    env_path = layout.keys_file
    if not env_path.is_file():
        report.line("FAIL", KEYS_FILE, "missing: run `cti-team init` on this folder")
    else:
        mode = stat.S_IMODE(env_path.stat().st_mode)
        report.line("ok" if mode & 0o077 == 0 else "FAIL", KEYS_FILE,
                    f"mode {mode:o}" + ("" if mode & 0o077 == 0 else f": run `chmod 600 {KEYS_FILE}`"))
    if (layout.root / ".env").exists():
        report.line("FAIL", ".env", f"keys live in {KEYS_FILE}: move the values there and delete .env")
    agents = layout.root / "AGENTS.md"
    safety = (product_root() / "core" / "safety.md").read_text(encoding="utf-8")
    safety = safety.split("\n", 1)[1].strip()               # as `cti-team build` writes it: without the title
    if not agents.is_file():
        report.line("FAIL", "adapter", "AGENTS.md missing: run `cti-team build`")
    elif safety not in agents.read_text(encoding="utf-8"):
        report.line("FAIL", "adapter", "AGENTS.md differs from the product's safety rules: run `cti-team build`")
    else:
        digest = hashlib.sha256(safety.encode()).hexdigest()[:12]
        report.line("ok", "adapter", f"AGENTS.md carries the safety rules ({digest})")


def check_samples(layout: Layout, report: Report) -> None:
    samples = layout.samples
    if not samples.is_dir():
        report.line("FAIL", "samples/", "missing: run `cti-team init` on this folder")
        return
    executable = [path.name[:12] for path in (*samples.iterdir(), *(samples / samplestore.OPEN_FOLDER).glob("*"))
                  if path.is_file() and path.stat().st_mode & 0o111]
    report.line("FAIL" if executable else "ok", "samples/ file modes",
                f"{len(executable)} executable file(s): {', '.join(executable[:5])}; run `chmod a-x`"
                if executable else "no executable file")
    plain = samplestore.plain_files(samples)
    report.line("warn" if plain else "ok", "samples/ zipped",
                f"{len(plain)} plain sample(s) not zipped: store each with `cti-team sample add <file>`" if plain
                else f"{len(samplestore.stored(samples))} zips (password `infected`)")
    open_folder = samples / samplestore.OPEN_FOLDER
    opened = sorted(path.name[:12] for path in open_folder.glob("*")) if open_folder.is_dir() else []
    report.line("warn" if opened else "ok", "samples/open",
                f"{len(opened)} plain cop(ies) left open: {', '.join(opened[:5])}; "
                "`cti-team sample close --all` when no work is in progress" if opened else "empty")
    report.line("ok" if shutil.which(samplestore.SEVEN_ZIP) else "FAIL", "7z",
                shutil.which(samplestore.SEVEN_ZIP) or "missing: needed to store and open samples (p7zip)")
    mount_point, options = mount_options(samples)
    required = layout.config.get("safety", {}).get("require_noexec", True)
    if "noexec" in options:
        report.line("ok", "samples/ noexec", f"mounted noexec at {mount_point}")
    else:
        hint = (f"mount {mount_point} is not noexec. One way: `sudo mount --bind {samples} {samples} && "
                f"sudo mount -o remount,bind,noexec,nosuid,nodev {samples}` (add it to /etc/fstab)")
        report.line("FAIL" if required else "warn", "samples/ noexec", hint)


# One JSON-RPC call over HTTP; the answer may come as JSON or as a server-sent event.
def post_json(url: str, payload: dict, session: str | None) -> tuple[dict | None, str | None]:
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if session:
        headers["Mcp-Session-Id"] = session
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers)
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        session = response.headers.get("Mcp-Session-Id") or session
        body = response.read().decode("utf-8", errors="replace")
    if not body.strip():
        return None, session
    if body.lstrip().startswith("{"):
        return json.loads(body), session
    for line in body.splitlines():
        if line.startswith("data:"):
            return json.loads(line[5:].strip()), session
    return None, session


def list_http_tools(url: str) -> list[str]:
    initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-03-26", "capabilities": {},
        "clientInfo": {"name": "cti-team-doctor", "version": "0"}}}
    session = None
    try:
        _, session = post_json(url, initialize, None)
        post_json(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
    except (urllib.error.HTTPError, json.JSONDecodeError):
        pass                                   # older servers answer tools/list without a handshake
    answer, _ = post_json(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, session)
    return [tool["name"] for tool in (answer or {}).get("result", {}).get("tools", [])]


# Names in the workspace keys file -> whether a value is set. Values are never kept or printed.
def env_names(layout: Layout) -> dict[str, bool]:
    names = {}
    path = layout.keys_file
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                name, value = line.split("=", 1)
                name = name.strip().removeprefix("export ").strip()
                names[name] = names.get(name, False) or bool(value.strip().strip("'\""))
    return names


def check_sandbox(layout: Layout, report: Report) -> None:
    from cti_team import sandbox

    present = sandbox.image_present(layout)
    name = sandbox.image_name(layout)
    if present:
        report.line("ok", "sandbox", f"image {name} built; runs have "
                    + ("a network ([sandbox] network = true)" if sandbox.network_on(layout) else "no network"))
    elif present is None:
        report.line("warn", "sandbox", "docker does not answer: no script can run")
    else:
        report.line("warn", "sandbox", f"image {name} not built: run `cti-team sandbox build`")


# A tool cti-team starts for an analysis: not answering is normal while it is stopped.
def check_container(profile: Profile, url: str, label: str, missing_level: str, report: Report) -> None:
    from cti_team import ghidra, repythonnet

    if profile.data.get("slot") == "dotnet":
        present = repythonnet.image_present(profile)
        if present is None:
            report.line(missing_level, label, f"{profile.name}: docker does not answer")
        elif not present:
            report.line(missing_level, label, f"{profile.name}: {repythonnet.BUILD_HINT}")
        elif repythonnet.running():
            report.line("ok", label, f"{profile.name}: starting, not serving yet at {url}")
        else:
            report.line("ok", label, f"{profile.name}: image built, stopped "
                                     "(started for an analysis by `cti-team repythonnet start`)")
        return
    present = ghidra.image_present(profile)
    program = ghidra.open_program() if present else None
    if present is None:
        report.line(missing_level, label, f"{profile.name}: docker does not answer")
    elif not present:
        report.line(missing_level, label, f"{profile.name}: {ghidra.BUILD_HINT}")
    elif program is not None:
        report.line("ok", label, f"{profile.name}: analysing {program[:12]}..., not serving yet at {url}")
    else:
        report.line("ok", label, f"{profile.name}: image built, nothing open "
                                 "(started per program by `cti-team ghidra open <sha256>`)")


def check_slot(layout: Layout, slot: str, definition: dict, profile: Profile | None,
               offline: bool, report: Report) -> None:
    label = f"slot {slot}"
    missing_level = "FAIL" if definition.get("required") else "warn"
    if profile is None:
        report.line(missing_level, label, "no tool selected")
        return
    if profile.transport == "http":
        url = profile.setting(layout, "url")
        if offline:
            report.line("ok", label, f"{profile.name} at {url} (not contacted)")
            return
        container = isinstance(profile.data.get("container"), dict)
        if container:
            from cti_team._lib import containers

            # Stopped: its address does not exist, and a request to it would wait for nothing.
            if not containers.listening(url):
                check_container(profile, url, label, missing_level, report)
                return
        try:
            tools = list_http_tools(url)
        except (OSError, ValueError) as error:
            if container:
                check_container(profile, url, label, missing_level, report)
                return
            report.line(missing_level, label, f"{profile.name} at {url}: no answer ({error})")
            return
        absent = [name for name in profile.required_tools if name not in tools]
        denied_present = [name for name in profile.denied_tools if name in tools]
        if absent:
            report.line("FAIL", label, f"{profile.name}: {len(tools)} tools, missing {', '.join(absent)}")
        else:
            note = f"; {len(denied_present)} denied by the adapter" if denied_present else ""
            report.line("ok", label, f"{profile.name} at {url}: {len(tools)} tools{note}")
        unclassified = sorted(name for name in tools if name not in profile.effects)
        if unclassified:
            report.line("warn", f"{label} tools", f"{len(unclassified)} tool(s) of the server have no effect class in "
                        f"the profile, so no role gets them: {', '.join(unclassified[:12])}"
                        + (" …" if len(unclassified) > 12 else "") + ". Classify them under [tools]")
        gone = sorted(name for name in profile.effects if name not in tools)
        if gone and not absent:
            report.line("ok", f"{label} tools", f"{len(gone)} classified tool(s) not offered by this version: "
                        f"{', '.join(gone[:8])}" + (" …" if len(gone) > 8 else ""))
        return
    command = profile.setting(layout, "command", [])
    if not command:
        report.line("FAIL", label, f"{profile.name}: no launch command; set [tools.{profile.name}] "
                                   f"command in {CONFIG_NAME}")
        return
    program = str(command[0])
    if not (shutil.which(program) or Path(program).is_file()):
        report.line("FAIL", label, f"{profile.name}: program {program!r} not found")
        return
    names = env_names(layout)
    unset = [name for name in profile.data["mcp"].get("env", []) if not names.get(name)]
    if unset:
        report.line("FAIL", label, f"{profile.name}: set {', '.join(unset)} in {KEYS_FILE}")
        return
    report.line("ok", label, f"{profile.name}: {program} found, keys set (started by `cti-team mcp`)")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    parser.add_argument("--offline", action="store_true", help="skip every network check")
    parser.add_argument("--preflight", action="store_true",
                        help="the table for the start of a session: how to read it, exit code 0")


PREFLIGHT_HEAD = "Preflight of the lab, run when this session started (`cti-team doctor`):\n"
PREFLIGHT_FOOT = """
How to read it:
- No FAIL row: the lab is ready. Do not mention this table.
- A FAIL row: before any work that needs what the row names, give the user the row and stop
  there. Do not install, repair or restart anything.
- A reverse-engineering tool shown as "stopped" or "nothing open" is ready: it starts when a
  program is opened."""


def run(arguments: argparse.Namespace, layout: Layout) -> int:
    if arguments.preflight:
        print(PREFLIGHT_HEAD)
    report = Report()
    check_workspace(layout, report)
    check_samples(layout, report)
    report.line("ok" if shutil.which("yara") else "warn", "yara",
                shutil.which("yara") or "not found (YARA matching on the workstation)")
    check_sandbox(layout, report)
    report.line("ok" if shutil.which("cti-team") else "warn", "cti-team on PATH",
                shutil.which("cti-team") or "not found: the guard hook and `cti-team mcp` need it "
                                            "(uv tool install cti-team)")
    profiles, problems = selected_profiles(layout)
    reported = set()
    for problem in problems:
        slot = problem.split(":")[0].replace("slot ", "")
        reported.add(slot)
        report.line("FAIL" if load_slots().get(slot, {}).get("required", True) else "warn",
                    f"slot {slot}", problem.split(": ", 1)[1])
    for slot, definition in load_slots().items():
        if slot not in reported:
            check_slot(layout, slot, definition, profiles.get(slot), arguments.offline, report)
    print(f"\n{report.failures} failed, {report.warnings} warnings")
    if arguments.preflight:
        print(PREFLIGHT_FOOT)
        return 0
    return 1 if report.failures else 0
