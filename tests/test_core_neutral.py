"""core/ stays free of one assistant's vocabulary, one lab's paths and one lab's identifiers."""

import re
from pathlib import Path

CORE = Path(__file__).resolve().parents[1] / "core"
FORBIDDEN = re.compile(
    r"\b(claude|anthropic|opus|sonnet|haiku|gpt|gemini)\b|mcp__|\.claude/|AskUserQuestion|SendMessage"
    r"|devops|(?<![a-z])/opt/|lab_check|devops-utils|python_sandbox|\bkb/|lab-(analysis|report|deploy|rules|manager)",
    re.IGNORECASE,
)
ALLOWED_FILES = {"templates/cti-team.toml"}        # names the default models of the shipped adapter


def test_core_is_neutral():
    hits = []
    for path in sorted(CORE.rglob("*")):
        relative = path.relative_to(CORE).as_posix()
        checked = path.suffix in {".md", ".toml", ".py", ".yar", ".csv", ".json"}
        if not path.is_file() or relative in ALLOWED_FILES or not checked:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if FORBIDDEN.search(line):
                hits.append(f"{relative}:{number}: {line.strip()[:110]}")
    assert not hits, "\n".join(hits)
