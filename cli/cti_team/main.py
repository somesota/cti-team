# Entry point of the `cti-team` command. One module per command, named like the command.

from __future__ import annotations

import argparse
import importlib
import sys

from cti_team import __version__
from cti_team._lib.layout import WorkspaceError, resolve_layout

# command name -> (module, one-line help). A command module offers add_arguments(parser) and
# run(arguments, layout); needs_layout(arguments) is optional and defaults to True.
COMMANDS = {
    "init": ("cti_team.init", "create a workspace"),
    "doctor": ("cti_team.doctor", "check the workspace, the tools and the platform"),
    "sample": ("cti_team.sample", "stored samples (zip, password infected): open, close, add, status"),
    "ghidra": ("cti_team.ghidra", "Ghidra headless in a container: open, close, status, build"),
    "sandbox": ("cti_team.sandbox", "Python on sample data in a container, network off: build, run, venv, status"),
    "hunt": ("cti_team.hunt", "query a threat-intelligence provider with the workspace keys"),
    "repythonnet": ("cti_team.repythonnet",
                    "RePythonNET in a container: start, stop, build; save and load a renamed or patched copy"),
    "session": ("cti_team.session", "start an assistant session with its own reverse-engineering containers"),
    "mcp": ("cti_team.mcp", "start the tool server of an integration with its keys"),
    "guard": ("cti_team.guard", "say whether a shell command breaks a safety rule"),
    "build": ("cti_team.build", "build the assistant adapter from core, integrations and overrides"),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cti-team", description="The cti-team command.")
    parser.add_argument("--version", action="version", version=f"cti-team {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="<command>")
    for name, (module_name, summary) in COMMANDS.items():
        module = importlib.import_module(module_name)
        module.add_arguments(commands.add_parser(name, help=summary))
    return parser


# `sandbox run --tool 7z -l x`: what follows a tool's name is the tool's, options included.
def sandbox_tool_words(argv: list[str]) -> list[str]:
    if argv[:2] == ["sandbox", "run"] and "--tool" in argv[:-1] and "--" not in argv:
        at = argv.index("--tool") + 2
        return [*argv[:at], "--", *argv[at:]]
    return argv


def main(argv: list[str] | None = None) -> int:
    arguments = build_parser().parse_args(sandbox_tool_words(sys.argv[1:] if argv is None else argv))
    module = importlib.import_module(COMMANDS[arguments.command][0])
    needs_layout = getattr(module, "needs_layout", lambda _arguments: True)
    layout = None
    if needs_layout(arguments):
        try:
            layout = resolve_layout()
        except WorkspaceError as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
    return module.run(arguments, layout)


if __name__ == "__main__":
    sys.exit(main())
