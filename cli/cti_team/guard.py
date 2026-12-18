"""Say whether a shell command breaks a safety rule of the lab.

    cti-team guard -- <command line>          prints `allow` or `deny: <reason>`, exit 0 or 1
    cti-team guard --hook claude-code         reads the hook JSON on stdin, exit 2 blocks the call

What it refuses:
  1. running a sample or anything derived from it: a path under samples/ or under a case's
     sandbox/out/ used as the program, as the script of an interpreter, as a preloaded library,
     sourced by the shell, or given execute permission (Rule 0);
  2. inline interpreter code that mentions such a path together with exec, eval, a dynamic
     import, a native library loader or a process launcher (Rule 0);
  3. reading a secrets file (.env, *.env, .env.*, anything in the workspace `secrets/`; `.env.example` is fine);
  4. a debugger or an emulator runner started from the shell;
  5. extracting a stored sample zip (`samples/*.zip`, a case's `extract.zip`) by hand: plain copies
     come only from `cti-team sample open`, which checks the hash and the mode. Listing is fine;
  6. Python on the workstation that runs a lab script (a case's sandbox/ or scratch/,
     modules/) or reads a sample (as an argument, or named in inline code): it runs in the
     container, network off, with `cti-team sandbox run`.
  7. a first-look or extraction tool (`file`, `strings`, `7z`, `innoextract`...) on a sample, on the
     workstation: it runs in the container too, with `cti-team sandbox run --case <sha256> --tool`.

A here-document (`<<EOF ... EOF`) is data for the program it feeds: its body is left out of the
parse, then read as code when that program is an interpreter (`python3 - <<EOF`, `bash <<EOF`).

It is a classifier of command text, not a sandbox: it cannot see what a script does once it
runs. The barrier that does not depend on it is the operating system (samples on a `noexec`
mount, mode 0440). Hashing a sample and matching it with `yara` are allowed.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from pathlib import Path

from cti_team._lib.layout import Layout

INTERPRETERS = {
    "python", "python3", "pypy", "pypy3", "bash", "sh", "zsh", "dash", "ksh", "fish",
    "wine", "wine64", "mono", "dotnet", "java", "node", "nodejs", "deno", "bun",
    "pwsh", "powershell", "cscript", "wscript", "rundll32", "regsvr32", "mshta",
    "perl", "ruby", "php", "lua", "qemu-x86_64", "qemu-i386", "box64", "box86",
}
# Programs that only make sense to run a target, whatever their arguments.
RUNNERS = {"gdb", "lldb", "strace", "ltrace", "winedbg", "x64dbg", "x32dbg", "windbg", "cdb",
           "wineconsole", "valgrind", "rr", "frida", "frida-trace"}
# Words that wrap another command: the wrapped command is what counts.
WRAPPERS = {"sudo", "env", "nohup", "nice", "ionice", "time", "timeout", "stdbuf", "xargs",
            "exec", "command", "setsid", "chroot", "unshare", "firejail", "proot"}
ARCHIVERS = {"unzip", "zipinfo", "funzip", "7z", "7za", "7zz", "7zr", "bsdtar"}
STATIC_TOOLS = {"7z", "7za", "7zz", "7zr", "innoextract", "cabextract", "msiinfo", "msiextract", "unzip", "unar",
                "lsar", "bsdtar", "upx", "binwalk", "file", "strings", "xxd", "hexdump", "od", "objdump", "readelf",
                "nm", "osslsigncode", "olevba", "oleid", "rtfobj", "lnkparse", "autoit-ripper", "pyi-archive_viewer",
                "pydisasm"}
SHELL_SOURCES = {"source", "."}
SEPARATORS = {";", "&&", "||", "|", "&", "|&", "(", ")", "{", "}", "\n"}
INLINE_CODE_FLAGS = {"-c", "-e", "--eval", "-Command", "-command", "-EncodedCommand"}
INLINE_DANGER = re.compile(
    r"\b(exec|eval|execfile|__import__|importlib|subprocess|os\.system|os\.exec\w*|"
    r"os\.spawn\w*|popen|ctypes|cdll|windll|LoadLibrary|dlopen|runpy|pickle\.load|marshal\.loads|"
    r"Invoke-Expression|iex|Start-Process|Add-Type|Reflection\.Assembly)\b"
)
PYTHONS = ("python", "pypy")
SANDBOX_ONLY = ("Python that reads a sample runs in the container, not on the workstation: put the script in "
                "the case's scratch/ (or sandbox/) and use cti-team sandbox run")
SHA256_NAME = re.compile(r"^[0-9a-f]{64}$")
ROLE_NAME = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
CHECK_SEPARATORS = {";", "&&", "\n"}
HEREDOC = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]+)'|\"([^\"\n]+)\"|\\?([A-Za-z0-9_.-]+))")
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}


# The command without here-document bodies, and the bodies in the order of their operators.
#
# Quotes, backslashes and comments are tracked as the shell does, so a `<<` inside a quoted
# string or a comment never starts a here-document (and never hides the lines after it). An
# unquoted newline becomes `;`: the shell runs each line as its own command.
def split_heredocs(command: str) -> tuple[str, list[str]]:
    out, bodies, pending, quote, index, size = [], [], [], None, 0, len(command)
    while index < size:
        char = command[index]
        if quote == "'":
            quote = None if char == "'" else quote
            out.append(char)
            index += 1
            continue
        if quote == '"':
            if char == "\\" and index + 1 < size:
                out.append(command[index:index + 2])
                index += 2
                continue
            quote = None if char == '"' else quote
            out.append(char)
            index += 1
            continue
        if char == "\\" and index + 1 < size:
            out.append(command[index:index + 2])
            index += 2
            continue
        if char in "'\"":
            quote = char
        elif char == "#" and (index == 0 or command[index - 1] in " \t\n;|&()"):
            stop = command.find("\n", index)
            stop = size if stop < 0 else stop
            out.append(command[index:stop])
            index = stop
            continue
        elif command.startswith("<<", index) and not command.startswith("<<<", index) \
                and (index == 0 or command[index - 1] != "<"):
            match = HEREDOC.match(command, index)
            if match:
                pending.append((match.group(1) == "-", match.group(2) or match.group(3) or match.group(4)))
                out.append(match.group(0))
                index = match.end()
                continue
        elif char == "\n":
            out.append(" ;\n")                  # an unquoted newline ends a command, as `;` does
            index += 1
            if not pending:
                continue
            for strip_tabs, delimiter in pending:
                body = []
                while index < size:
                    stop = command.find("\n", index)
                    line = command[index:size if stop < 0 else stop]
                    index = size if stop < 0 else stop + 1
                    if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                        break
                    body.append(line)
                bodies.append("\n".join(body))
            pending = []
            continue
        out.append(char)
        index += 1
    return "".join(out), bodies


# Capabilities of the role the hook payload names (overrides first), or None for no such role.
def role_capabilities(layout: Layout | None, agent_type: str) -> list[str] | None:
    from cti_team._lib.layout import product_root
    from cti_team.build import parse_front_matter

    if not ROLE_NAME.match(agent_type):
        return None
    candidates = ([layout.root / "overrides" / "roles" / f"{agent_type}.md"] if layout else []) + [
        product_root() / "core" / "roles" / f"{agent_type}.md"]
    for path in candidates:
        if path.is_file():
            fields, _ = parse_front_matter(path.read_text(encoding="utf-8"))
            capabilities = fields.get("capabilities", [])
            return capabilities if isinstance(capabilities, list) else []
    return None


# A role with the `checks` capability and no `shell` may run `cti-team check` and nothing else.
def checks_only_reason(command: str) -> str | None:
    refusal = "this role may run `cti-team check ...` only, one command or several joined by && or ;"
    if "$" in command or "`" in command:
        return refusal + " (no substitution)"
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return "command cannot be parsed (unbalanced quotes)"
    segments, current = [], []
    for token in tokens:
        if token in CHECK_SEPARATORS:
            segments.append(current)
            current = []
        elif set(token) <= set("|&<>();{}"):
            return refusal + f" (no `{token}`)"
        else:
            current.append(token)
    segments.append(current)
    segments = [segment for segment in segments if segment]
    if not segments:
        return refusal
    for segment in segments:
        if Guard.program_base(segment[0]) != "cti-team" or segment[1:2] != ["check"]:
            return refusal
    return None


def is_secret_file(token: str) -> bool:
    name = Path(token).name
    if name.endswith(".example"):
        return False
    if Path(token).parent.name == "secrets" and name != ".gitkeep":
        return True                                  # the keys folder of a workspace (and of infra)
    return name == ".env" or name.endswith(".env") or name.startswith(".env.")


class Guard:

    def __init__(self, layout: Layout | None, cwd: Path | None = None) -> None:
        self.cwd = (cwd or Path.cwd()).resolve()
        self.samples = layout.samples.resolve() if layout else None
        self.cases = layout.cases.resolve() if layout else None
        self.root = layout.root.resolve() if layout else None

    def resolved(self, text: str) -> Path | None:
        path = Path(text).expanduser()
        try:
            return (path if path.is_absolute() else self.cwd / path).resolve()
        except OSError:
            return None

    # True for a file under a case's sandbox/ or scratch/, or under modules/extractors.
    def is_lab_script(self, token: str) -> bool:
        path = self.resolved(token)
        if path is None or self.root is None:
            return False
        if self.cases and self.cases in path.parents:
            relative = path.relative_to(self.cases).parts
            return len(relative) >= 3 and relative[1] in ("sandbox", "scratch")
        modules = self.root / "modules" / "extractors"
        return modules in path.parents and ".venv" not in path.parts

    # True for a stored sample archive: samples/<sha256>.zip, which only `cti-team sample` opens.
    def is_stored_zip(self, token: str) -> bool:
        path = self.resolved(token)
        return path is not None and path.suffix.lower() == ".zip" and "sandbox" not in path.parts

    # True for a path under samples/ or under a case's sandbox/out/.
    def is_sample_path(self, token: str) -> bool:
        text = token.split("=", 1)[1] if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token) else token
        if not text or text.startswith("-"):
            return False
        path = Path(text).expanduser()
        resolved = (path if path.is_absolute() else self.cwd / path)
        try:
            resolved = resolved.resolve()
        except OSError:
            return False
        if self.samples and (resolved == self.samples or self.samples in resolved.parents):
            return True
        if self.cases and self.cases in resolved.parents:
            relative = resolved.relative_to(self.cases).parts
            if len(relative) >= 3 and relative[1:3] == ("sandbox", "out"):
                return True
        # Without a workspace, fall back on the shape of the path.
        parts = Path(text).parts
        return "samples" in parts[:-1] and bool(SHA256_NAME.match(parts[-1].lower()))

    # Reason for a refusal, or None when the command is allowed.
    def classify(self, command: str) -> str | None:
        command, bodies = split_heredocs(command)
        saved, self.heredocs = getattr(self, "heredocs", []), list(bodies)
        try:
            return self.classify_text(command)
        finally:
            self.heredocs = saved

    def classify_text(self, command: str) -> str | None:
        try:
            lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            tokens = list(lexer)
        except ValueError:
            return "command cannot be parsed (unbalanced quotes)"
        segments, current = [], []
        for token in tokens:
            if token in SEPARATORS:
                segments.append(current)
                current = []
            else:
                current.append(token)
        segments.append(current)
        for segment in segments:
            reason = self.classify_segment(segment)
            if reason:
                return reason
        return None

    # Program name without path, version suffix or .exe: `/usr/bin/python3.12` -> `python`.
    @staticmethod
    def program_base(token: str) -> str:
        name = (Path(token).name or token).lower()
        return re.sub(r"(\d+(\.\d+)*)?(\.exe)?$", "", name) or name

    # Remove `<< DELIM` from a segment; return it and the body that feeds its program.
    def take_heredocs(self, tokens: list[str]) -> tuple[list[str], str | None]:
        kept, stdin, index = [], None, 0
        while index < len(tokens):
            if tokens[index] in ("<<", "<<-") and index + 1 < len(tokens):
                body = self.heredocs.pop(0) if self.heredocs else ""
                stdin = body if stdin is None else stdin + "\n" + body
                index += 2
                continue
            kept.append(tokens[index])
            index += 1
        return kept, stdin

    # A here-document read by an interpreter: shell commands, or inline code.
    def classify_stdin(self, name: str, base: str, code: str) -> str | None:
        if base in SHELLS:
            return self.classify(code)
        return self.inline_code_reason(name, code)

    def inline_code_reason(self, name: str, code: str) -> str | None:
        mentions_sample = any(self.is_sample_path(word.strip("'\"(),;[]"))
                              for word in re.split(r"[\s'\"(),;]+", code) if "/" in word)
        if mentions_sample and INLINE_DANGER.search(code):
            return f"inline {name} code loads or runs a sample (Rule 0)"
        if mentions_sample and self.program_base(name) in PYTHONS:
            return SANDBOX_ONLY
        return None

    def classify_segment(self, tokens: list[str], stdin: str | None = None) -> str | None:
        if stdin is None:
            tokens, stdin = self.take_heredocs(tokens)
        for token in tokens:
            if is_secret_file(token.split("=", 1)[-1]) and not token.startswith("-"):
                return f"reads a secrets file ({Path(token).name})"
        # Assignments before the program, then wrappers.
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
                if token.split("=", 1)[0] in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "PYTHONPATH",
                                              "PYTHONSTARTUP", "NODE_OPTIONS", "PERL5LIB", "BASH_ENV") \
                        and self.is_sample_path(token):
                    return f"{token.split('=', 1)[0]} points at a sample (Rule 0)"
                index += 1
            elif Path(token).name in WRAPPERS:
                index += 1
                while index < len(tokens) and (tokens[index].startswith("-")
                                               or re.fullmatch(r"[0-9.]+[smhd]?", tokens[index])):
                    index += 1
                # A wrapper option may take a value (`sudo -u nobody ...`): also look at every
                # later word that names an interpreter or a runner.
                for later in range(index + 1, len(tokens)):
                    if self.program_base(tokens[later]) in INTERPRETERS | RUNNERS:
                        reason = self.classify_segment(tokens[later:], stdin)
                        if reason:
                            return reason
            else:
                break
        rest = tokens[index:]
        if not rest:
            return None
        program, arguments = rest[0], rest[1:]
        name = Path(program).name or program
        base = self.program_base(program)
        if self.is_sample_path(program):
            return "runs a sample (Rule 0)"
        if base == "cti-team" and arguments[:2] == ["repythonnet", "purge"]:
            return "deletes the volume of the .NET server; only the user runs it, in their own terminal"
        if base == "cti-team" and arguments[:1] == ["session"] and "--list" not in arguments:
            return "starts an assistant session; only the user runs it, in their own terminal"
        if program in SHELL_SOURCES and arguments and self.is_sample_path(arguments[0]):
            return "sources a sample in the shell (Rule 0)"
        if base in RUNNERS:
            return f"{name} is a debugger or runner; the lab is static only (Rule 0)"
        if name == "chmod" and any(self.is_sample_path(argument) for argument in arguments):
            return "changes the mode of a sample (samples are never made executable, Rule 0)"
        if name in ("install", "cp", "mv", "ln") and len(arguments) >= 2 and self.is_sample_path(arguments[0]) \
                and any(a in ("-m", "--mode") or a.startswith("--mode=") for a in arguments):
            return "copies a sample with a mode change (Rule 0)"
        if base in ARCHIVERS and any(argument.lower().endswith(".zip") and self.is_sample_path(argument)
                                     for argument in arguments):
            listing = (base in ("unzip", "zipinfo") and any(a in ("-l", "-v", "-Z", "-t") for a in arguments)) \
                or (base.startswith("7z") and arguments[:1] in (["l"], ["t"]))
            if not listing:
                return "extracts a stored sample zip; use `cti-team sample open <sha256>` instead"
        if name in STATIC_TOOLS and any(self.is_sample_path(a) and not self.is_stored_zip(a) for a in arguments):
            return (f"{name} on a sample runs in the container, not on the workstation: "
                    f"cti-team sandbox run --case <sha256> --tool {name} ...")
        if base in INTERPRETERS or name.lower() in INTERPRETERS:
            return self.classify_interpreter(name, arguments, stdin)
        return None

    def classify_interpreter(self, name: str, arguments: list[str], stdin: str | None = None) -> str | None:
        base = self.program_base(name)
        index = 0
        while index < len(arguments):
            argument = arguments[index]
            if argument in INLINE_CODE_FLAGS and index + 1 < len(arguments):
                return self.inline_code_reason(name, arguments[index + 1])
            if argument == "-m" or argument in ("-jar", "-cp", "-classpath", "--require", "-r"):
                if index + 1 < len(arguments) and self.is_sample_path(arguments[index + 1]):
                    return f"{name} {argument} loads a sample as code (Rule 0)"
                index += 2
                continue
            if argument == "-" and stdin is not None:
                return self.classify_stdin(name, base, stdin)
            if argument.startswith("-"):
                index += 1
                continue
            # First positional argument: the script or program the interpreter runs.
            if self.is_sample_path(argument):
                return f"{name} runs a sample as its script or program (Rule 0)"
            if base in PYTHONS and self.is_lab_script(argument):
                return ("lab scripts run in the container, not with the workstation's Python: "
                        f"cti-team sandbox run {argument} ...")
            if base in PYTHONS and any(self.is_sample_path(later) for later in arguments[index + 1:]):
                return SANDBOX_ONLY
            return None
        if stdin is not None:                    # no script given: the interpreter reads its stdin
            return self.classify_stdin(name, base, stdin)
        return None


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    parser.add_argument("--hook", choices=["claude-code"],
                        help="read a pre-execution hook payload on stdin instead of arguments")
    parser.add_argument("words", nargs=argparse.REMAINDER, help="the command line to classify")


def needs_layout(arguments: argparse.Namespace) -> bool:
    return False


def run(arguments: argparse.Namespace, layout: Layout | None) -> int:
    from cti_team._lib.layout import WorkspaceError, resolve_layout

    cwd = None
    agent_type = ""
    if arguments.hook:
        try:
            payload = json.load(sys.stdin)
        except json.JSONDecodeError:
            print("cti-team guard: unreadable hook payload", file=sys.stderr)
            return 2
        command = str(payload.get("tool_input", {}).get("command", ""))
        cwd = Path(payload["cwd"]) if payload.get("cwd") else None
        agent_type = str(payload.get("agent_type") or "")
    else:
        words = arguments.words[1:] if arguments.words[:1] == ["--"] else arguments.words
        command = words[0] if len(words) == 1 else shlex.join(words)
    try:
        layout = resolve_layout(getattr(arguments, "v1_root", None))
    except WorkspaceError:
        layout = None
    reason = Guard(layout, cwd).classify(command)
    if arguments.hook and not reason and agent_type:
        capabilities = role_capabilities(layout, agent_type) or []
        if "checks" in capabilities and "shell" not in capabilities:
            reason = checks_only_reason(command)
    if arguments.hook:
        if reason:
            print(f"Blocked by the lab safety guard: {reason}.", file=sys.stderr)
            return 2
        return 0
    print(f"deny: {reason}" if reason else "allow")
    return 1 if reason else 0
