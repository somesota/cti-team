"""Query a threat-intelligence provider with the workspace's API keys.

    cti-team hunt <provider> [provider options]
    cti-team hunt <provider> --help          the provider's own options
    cti-team hunt --list

Providers: virustotal, threatfox, urlhaus, malwarebazaar, shodan, censys, joesandbox (API keys),
crtsh (no key).
Keys are read from the workspace `secrets/cti-team.env` by this command, so nothing else has to read that file.
The keyed providers need two packages the rest of the command does not: install them with
`uv tool install 'cti-team[hunt]'` (requests, python-dotenv). crtsh needs neither.

Only public identifiers leave the lab through this command (hashes, network indicators, public
family names): never report text, paths or decoded private content.
"""

from __future__ import annotations

import argparse
import importlib
import os
import sys

from cti_team._lib.layout import Layout

PROVIDERS = ("virustotal", "threatfox", "urlhaus", "malwarebazaar", "shodan", "censys", "joesandbox", "crtsh")


# Put the KEY=value lines of the workspace keys file in the environment (existing values win).
def load_keys(layout: Layout) -> None:
    path = layout.keys_file
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name, value = name.strip().removeprefix("export ").strip(), value.strip().strip("'\"")
        if value:                                   # an empty line never hides a set one
            os.environ.setdefault(name, value)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    parser.add_argument("--list", action="store_true", help="list the providers")
    parser.add_argument("provider", nargs="?", choices=PROVIDERS)
    parser.add_argument("options", nargs=argparse.REMAINDER, help="options of the provider")


def run(arguments: argparse.Namespace, layout: Layout) -> int:
    if arguments.list or not arguments.provider:
        print("\n".join(PROVIDERS))
        return 0
    load_keys(layout)
    try:
        module = importlib.import_module(f"cti_team._lib.providers.{arguments.provider}")
    except ImportError as error:
        print(f"error: {error}. Install the hunting extras: uv tool install 'cti-team[hunt]'",
              file=sys.stderr)
        return 2
    sys.argv = [f"cti-team hunt {arguments.provider}", *arguments.options]
    result = module.main()
    return int(result) if isinstance(result, int) else 0
