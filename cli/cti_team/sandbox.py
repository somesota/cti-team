"""Python on sample data, in a container: the developer's scripts and the reverse engineer's checks, network off.

    cti-team sandbox build                   build the image from sandbox-env/ (requirements.txt,
                                             pipeline.lock if present). The only step that
                                             downloads anything; it never sees a sample
    cti-team sandbox run [--case SHA256] <script.py> [arguments]
                                             run one script with `python -I`. A script of a
                                             module folder runs in that folder's .venv
    cti-team sandbox run [--case SHA256] --tool maco <folder> [arguments]
                                             run a tool of the folder's .venv on the folder
    cti-team sandbox run --case SHA256 --tool <7z|innoextract|file|strings|olevba|...> [arguments]
                                             run a static tool of the image on that case: listing,
                                             extraction, first look. It writes in the case's sandbox/
    cti-team sandbox venv <folder>           build <folder>/.venv from its requirements.txt, with
                                             no network, from the wheels kept in the image
    cti-team sandbox status                  is the image built, and from which requirements

What a run can see, at the same paths as on the workstation:
    samples/open/                 read-only (the open copies)
    cases/<sha256>/               read-only, and its sandbox/ writable: the case of the script,
                                  or the one named with --case. A script of the case's scratch/
                                  (the reverse engineer's quick checks) writes in scratch/ only
    the module folder             writable, when the script or the tool belongs to one
Nothing else of the workspace is there: no `secrets/`, no other case, no report.

The network is a setting of the workspace, not an option of a run: off, unless `network = true`
under [sandbox] in cti-team.toml. The build of a module's .venv is offline whatever the setting.

A script is a `.py` file under cases/<sha256>/sandbox/ (never its out/), cases/<sha256>/scratch/
or modules/.

Every container is named cti-team-sandbox-<case, 8 characters>-<sandbox|scratch|tool|module>-<4 random>,
so `docker ps` and `docker events` say which case and which kind of run it is. A run on a case adds
one line to cases/<sha256>/traces/sandbox-runs.log: start (UTC), duration, exit code, network,
container name, command.
Exit code: the script's own; 1 failed before it ran; 2 wrong use.
"""

from __future__ import annotations

import argparse
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from cti_team._lib.layout import Layout, product_root

IMAGE = "cti-team-sandbox"
RUN_LOG = "sandbox-runs.log"               # in a case's traces/: one line per run on that case
FOLDER = "sandbox-env"                     # in the workspace: requirements.txt, pipeline.lock, Dockerfile
WHEELS = "/wheels"                         # in the image: the wheels of every pinned library
CASE_SCRIPT_FOLDERS = ("sandbox", "scratch")   # in a case: the developer's scripts, the reverse engineer's checks
MODULE_TOOLS = ("maco",)                       # run from a module's own .venv, on the module folder
CASE_TOOLS = ("7z", "innoextract", "cabextract", "msiinfo", "msiextract", "unzip", "unar", "upx", "file", "strings",
              "xxd", "objdump", "readelf", "osslsigncode", "olevba", "oleid", "rtfobj", "lnkparse", "autoit-ripper",
              "pyi-archive_viewer", "pydisasm")   # static tools of the image, run on a case
TOOLS = (*MODULE_TOOLS, *CASE_TOOLS)                          # programs of a module's .venv that `run --tool` may start
BUILD_SECONDS = 3600
DOCKER_SECONDS = 60


# A request the sandbox refuses: the message says why.
class SandboxError(Exception):
    pass


# What a script belongs to: a case, or a module folder with its own .venv.
@dataclass(frozen=True)
class Owner:

    kind: str                              # "case" or "folder"
    folder: Path                           # cases/<sha256>, or the module folder
    writable: Path                         # what the run may write: the case's sandbox/ or scratch/, or the folder


# One `sandbox run`: its `docker run` line, the case it works on (if any) and what kind of run it is.
@dataclass(frozen=True)
class Run:

    command: list[str]
    case: Path | None                      # cases/<sha256>: the script's case, or the one named with --case
    label: str                             # "sandbox", "scratch", a tool's name, or the module folder's name


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    actions = parser.add_subparsers(dest="action", required=True, metavar="<action>")
    actions.add_parser("build", help="build the image from sandbox-env/")
    running = actions.add_parser("run", help="run one script or tool in the container")
    running.add_argument("--case", metavar="SHA256", help="also mount this case (its sandbox/ writable)")
    running.add_argument("--tool", choices=TOOLS,
                         help="run this tool, not a script: maco on a module folder, a static tool on a case")
    running.add_argument("words", nargs=argparse.REMAINDER, metavar="<script.py | folder | tool arguments> [arguments]")
    venv = actions.add_parser("venv", help="build a module folder's own .venv, with no network")
    venv.add_argument("folder")
    actions.add_parser("status", help="is the image built")


# Whether runs have a network: the workspace's choice, [sandbox] network in cti-team.toml. Off by default.
def network_on(layout: Layout) -> bool:
    return layout.config.get("sandbox", {}).get("network", False) is True


def image_name(layout: Layout) -> str:
    return str(layout.config.get("sandbox", {}).get("image", IMAGE))


def docker(*arguments: str, timeout: int = DOCKER_SECONDS) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=timeout)


# Whether the image exists; None when docker itself does not answer.
def image_present(layout: Layout) -> bool | None:
    if not shutil.which("docker"):
        return None
    try:
        return docker("image", "inspect", "--format", "{{.Id}}", image_name(layout)).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return None


def inside(path: Path, folder: Path) -> bool:
    return path == folder or folder in path.parents


# A path given on the command line, resolved; it must stay in the workspace.
def workspace_path(layout: Layout, text: str) -> Path:
    path = Path(text).expanduser()
    path = (path if path.is_absolute() else Path.cwd() / path).resolve()
    if not inside(path, layout.root.resolve()):
        raise SandboxError(f"{text} is outside the workspace")
    return path


def module_roots(layout: Layout) -> list[Path]:
    root = layout.root.resolve()
    return [root / "modules" / "extractors", root / "modules" / "unpackers"]


# The case or the folder a script (or a folder itself) belongs to.
def owner_of(layout: Layout, path: Path) -> Owner:
    samples, cases = layout.samples.resolve(), layout.cases.resolve()
    if inside(path, samples):
        raise SandboxError("a sample is data, never the script (Rule 0)")
    if inside(path, cases):
        parts = path.relative_to(cases).parts
        if len(parts) >= 3 and parts[1] in CASE_SCRIPT_FOLDERS:
            if parts[1:3] == ("sandbox", "out"):
                raise SandboxError("sandbox/out/ holds what was decoded from the sample: data, never "
                                   "the script (Rule 0)")
            return Owner("case", cases / parts[0], cases / parts[0] / parts[1])
        raise SandboxError(f"in a case, scripts live in {layout.case_label}/<sha256>/sandbox/ (the developer's) "
                           "or scratch/ (the reverse engineer's quick checks)")
    for root in module_roots(layout):
        if inside(path, root) and path != root:
            for folder in (path, *path.parents):
                if folder == root:
                    break
                if (folder / "requirements.txt").is_file():
                    return Owner("folder", folder, folder)
            raise SandboxError(f"no requirements.txt in the folder of {path.name}: a module "
                               "states its own libraries")
    raise SandboxError("a script lives in cases/<sha256>/sandbox/ or scratch/, or modules/")


# `docker run` up to the image: locked down, the analyst's own user, the given mounts.
def base_command(layout: Layout, network: bool, mounts: list[tuple[Path, bool]]) -> list[str]:
    command = [
        "docker", "run", "--rm", "--init", "--interactive",
        "--network", "bridge" if network else "none",
        "--read-only", "--tmpfs", "/tmp:rw,exec,size=1g",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "1024",
        "--user", f"{os.getuid()}:{os.getgid()}",
        "--env", "HOME=/tmp", "--env", "PYTHONDONTWRITEBYTECODE=1",
        "--workdir", str(layout.root.resolve()),
    ]
    memory = layout.config.get("sandbox", {}).get("memory")
    if memory:
        command += ["--memory", str(memory)]
    if sys.stdin.isatty() and sys.stdout.isatty():
        command.append("--tty")
    for path, writable in sorted(mounts):
        command += ["--volume", f"{path}:{path}:{'rw' if writable else 'ro'}"]
    return [*command, image_name(layout)]


def case_mounts(case: Path, writable: Path) -> list[tuple[Path, bool]]:
    writable.mkdir(parents=True, exist_ok=True)
    return [(case, False), (writable, True)]


# The case folder for a SHA256 or a unique prefix of one.
def named_case(layout: Layout, prefix: str) -> Path:
    cases = layout.cases.resolve()
    found = [path for path in cases.glob(f"{prefix.lower()}*") if path.is_dir()] if prefix.isalnum() else []
    if len(found) != 1:
        raise SandboxError(f"{len(found)} cases match '{prefix}'")
    return found[0]


# The full `docker run` line of `cti-team sandbox run`. Raises SandboxError on a refusal.
def run_command(layout: Layout, words: list[str], case: str | None = None, tool: str | None = None) -> list[str]:
    return plan_run(layout, words, case, tool).command


# The name of one container: which case, which kind of run; the random end keeps two runs apart.
def container_name(case: Path | None, label: str) -> str:
    subject = case.name[:8] if case else "module"
    return f"{IMAGE}-{subject}-{re.sub(r'[^A-Za-z0-9_.-]', '_', label)}-{secrets.token_hex(2)}"


# `command` with the container's name set.
def named(command: list[str], name: str) -> list[str]:
    return [*command[:2], "--name", name, *command[2:]]


# Add the line of one finished run to the case's traces/sandbox-runs.log. Never fails the run.
def log_run(case: Path, name: str, words: list[str], network: bool, started: float, code: int) -> None:
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started))
    told = " ".join(re.sub(r"\s+", " ", word) for word in words)
    line = (f"{stamp}  {time.time() - started:7.1f}s  exit={code:<3}  net={'on ' if network else 'off'}  "
            f"{name}  {told}\n")
    try:
        (case / "traces").mkdir(exist_ok=True)
        with (case / "traces" / RUN_LOG).open("a", encoding="utf-8") as log:
            log.write(line)
    except OSError as error:
        print(f"warning: run not logged ({error})", file=sys.stderr)


# One run, planned: the command, its case and its kind. Raises SandboxError on a refusal.
def plan_run(layout: Layout, words: list[str], case: str | None = None, tool: str | None = None) -> Run:
    network = network_on(layout)
    mounts: list[tuple[Path, bool]] = []
    open_samples = (layout.samples / "open").resolve()
    if open_samples.is_dir():
        mounts.append((open_samples, False))
    if tool in CASE_TOOLS:
        if not case:
            raise SandboxError(f"--tool {tool} needs --case <sha256>: the case it works on")
        chosen = named_case(layout, case)
        command = [*base_command(layout, network, mounts + case_mounts(chosen, chosen / "sandbox")), tool, *words]
        return Run(command, chosen, tool)
    if not words:
        raise SandboxError("name the script to run" if not tool else "name the module folder")
    target = workspace_path(layout, words[0])
    owner = owner_of(layout, target)
    if tool:
        if owner.kind != "folder" or not target.is_dir():
            raise SandboxError(f"--tool {tool} takes a module folder (the one with requirements.txt)")
        program = [str(owner.folder / ".venv" / "bin" / tool), str(target)]
    else:
        if target.suffix != ".py" or not target.is_file():
            raise SandboxError(f"{words[0]} is not a .py file")
        python = str(owner.folder / ".venv" / "bin" / "python") if owner.kind == "folder" else "python"
        program = [python, "-I", str(target)]
    if owner.kind == "folder":
        if not (owner.folder / ".venv" / "pyvenv.cfg").is_file():      # its python exists in the image only
            raise SandboxError(f"{owner.folder.name} has no .venv yet; run: cti-team sandbox venv "
                               f"{os.path.relpath(owner.folder)}")
        mounts.append((owner.folder, True))
    else:
        mounts += case_mounts(owner.folder, owner.writable)
    chosen = named_case(layout, case) if case else None
    if chosen and chosen != owner.folder:
        mounts += case_mounts(chosen, chosen / "sandbox")
    command = [*base_command(layout, network, mounts), *program, *words[1:]]
    if owner.kind == "case":
        return Run(command, owner.folder, owner.writable.name)
    return Run(command, chosen, owner.folder.name)


# The two `docker run` lines that build a folder's .venv: create it, then install its pins.
def venv_commands(layout: Layout, folder_text: str) -> list[list[str]]:
    folder = workspace_path(layout, folder_text)
    owner = owner_of(layout, folder)
    if owner.kind != "folder" or owner.folder != folder:
        raise SandboxError(f"{folder_text} is not a module folder (no requirements.txt in it)")
    base = base_command(layout, False, [(folder, True)])
    venv = folder / ".venv"
    install = [str(venv / "bin" / "pip"), "install", "--no-index", "--no-cache-dir", "--require-virtualenv",
               "--find-links", WHEELS, "-r", str(folder / "requirements.txt")]
    return [[*base, "python", "-I", "-m", "venv", "--clear", str(venv)], [*base, *install]]


# Write the build context to `target`; return the pefile pin and whether a lock was used.
def build_context(layout: Layout, target: Path) -> tuple[str, bool]:
    source = layout.root / FOLDER
    template = product_root() / "core" / "templates" / FOLDER
    source.mkdir(exist_ok=True)
    for name in ("requirements.txt", "Dockerfile", "README.md"):
        if not (source / name).exists():
            shutil.copyfile(template / name, source / name)

    def without_pefile(path: Path) -> list[str]:
        return [line for line in path.read_text(encoding="utf-8").splitlines()
                if not line.startswith("pefile==")]

    requirements = (source / "requirements.txt").read_text(encoding="utf-8").splitlines()
    pins = [line.split("#")[0].strip() for line in requirements if line.startswith("pefile==")]
    if len(pins) != 1:
        raise SandboxError(f"{FOLDER}/requirements.txt must pin pefile once (pefile==<version>)")
    lock = source / "pipeline.lock"
    (target / "requirements.txt").write_text("\n".join(without_pefile(source / "requirements.txt")) + "\n",
                                             encoding="utf-8")
    (target / "constraints.txt").write_text(
        "\n".join(without_pefile(lock)) + "\n" if lock.is_file() else "", encoding="utf-8")
    shutil.copyfile(source / "Dockerfile", target / "Dockerfile")
    return pins[0], lock.is_file()


def run_build(layout: Layout) -> int:
    with tempfile.TemporaryDirectory(prefix="cti-team-sandbox-") as work:
        pefile, locked = build_context(layout, Path(work))
        if not locked:
            print(f"warning: no {FOLDER}/pipeline.lock: direct pins only, their dependencies may differ "
                  "from the pipeline image", file=sys.stderr)
        command = ["docker", "build", "--tag", image_name(layout), "--build-arg", f"PEFILE={pefile}"]
        python = layout.config.get("sandbox", {}).get("python")
        if python:
            command += ["--build-arg", f"PYTHON_VERSION={python}"]
        built = subprocess.run([*command, work], timeout=BUILD_SECONDS)
    if built.returncode != 0:
        return 1
    print(f"built   {image_name(layout)}; its libraries: docker run --rm {image_name(layout)}")
    return 0


def run_status(layout: Layout) -> int:
    present = image_present(layout)
    print(f"image     {image_name(layout)}: "
          + {True: "built", False: "not built (cti-team sandbox build)", None: "docker does not answer"}[present])
    source = layout.root / FOLDER
    requirements = "present" if (source / "requirements.txt").is_file() else "missing (created by the build)"
    lock = "present" if (source / "pipeline.lock").is_file() else "none"
    print(f"source    {source}/requirements.txt: {requirements}; pipeline.lock: {lock}")
    print("network   " + ("on for every run" if network_on(layout) else "off for every run")
          + " ([sandbox] network in cti-team.toml)")
    return 0 if present else 1


def run(arguments: argparse.Namespace, layout: Layout) -> int:
    if arguments.action == "status":
        return run_status(layout)
    if not shutil.which("docker"):
        print("error: docker is not found", file=sys.stderr)
        return 1
    try:
        if arguments.action == "build":
            return run_build(layout)
        if image_present(layout) is not True:
            print(f"error: the image {image_name(layout)} is not built; run: cti-team sandbox build",
                  file=sys.stderr)
            return 1
        if arguments.action == "venv":
            for command in venv_commands(layout, arguments.folder):
                done = subprocess.run(named(command, container_name(None, "venv")))
                if done.returncode != 0:
                    return 1
            print(f"ready   {arguments.folder}/.venv (it runs in the sandbox only)")
            return 0
        words = arguments.words[1:] if arguments.words[:1] == ["--"] else arguments.words
        planned = plan_run(layout, words, arguments.case, arguments.tool)
        name, started, code = container_name(planned.case, planned.label), time.time(), 130
        try:
            code = subprocess.run(named(planned.command, name)).returncode
        finally:
            if planned.case:
                log_run(planned.case, name, words, network_on(layout), started, code)
        return code
    except SandboxError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except subprocess.TimeoutExpired as error:
        print(f"error: docker did not answer in time ({' '.join(map(str, error.cmd[:3]))})", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
