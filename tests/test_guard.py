"""The guard on commands the lab really runs (allowed) and on the ones Rule 0 forbids."""

from pathlib import Path

import pytest

from cti_team._lib.layout import workspace_layout
from cti_team.guard import Guard

SHA = "a" * 64


@pytest.fixture()
def guard(tmp_path: Path) -> Guard:
    (tmp_path / "samples").mkdir()
    (tmp_path / "samples" / SHA).write_bytes(b"MZ")
    (tmp_path / "cases" / SHA / "sandbox" / "out").mkdir(parents=True)
    return Guard(workspace_layout(tmp_path), cwd=tmp_path)


ALLOWED = [
    f"sha256sum samples/{SHA}",
    f"yara -s cases/{SHA}/yara/{SHA[:12]}.yar samples/{SHA}",
    f"cti-team sandbox run cases/{SHA}/sandbox/extract_config.py samples/open/{SHA}",
    "python3 -I /tmp/own_check.py",
    f"cp samples/{SHA} /tmp/copy.bin",
    "cti-team check stix abc",
    "cti-team repythonnet stop",
    "cti-team session --list",
    "cat .env.example",
    f"ls -l cases/{SHA}/sandbox/out/",
    f"cti-team sandbox run cases/{SHA}/sandbox/validate.py cases/{SHA}/sandbox/out/payload.bin",
    "git status && git diff",
]

DENIED = [
    f"samples/{SHA}",
    f"./samples/{SHA} --help",
    f"wine samples/{SHA}",
    f"mono samples/{SHA}",
    f"python3 samples/{SHA}",
    f"bash samples/{SHA}",
    f"sh -x samples/{SHA}",
    f"chmod +x samples/{SHA}",
    f"chmod 755 samples/{SHA} && ls",
    f"echo hi; wine64 samples/{SHA}",
    f"sudo -u nobody wine samples/{SHA}",
    f"timeout 30 wine samples/{SHA}",
    f"env FOO=1 mono samples/{SHA}",
    f"LD_PRELOAD=samples/{SHA} ls",
    f"source samples/{SHA}",
    f". samples/{SHA}",
    f"gdb samples/{SHA}",
    "strace -f ls",
    f"java -jar samples/{SHA}",
    f"rundll32 samples/{SHA},Start",
    f"python3 -c \"exec(open('samples/{SHA}').read())\"",
    f"python3 -c \"import ctypes; ctypes.CDLL('samples/{SHA}')\"",
    f"python3 cases/{SHA}/sandbox/out/decoded.py",
    f"python3 -I cases/{SHA}/sandbox/extract_config.py samples/{SHA}",
    "sandbox-env/.venv/bin/python -I modules/extractors/acme/fam/fam_extractor.py x",
    f"python3 -I -c \"import hashlib; print(hashlib.sha256(open('samples/{SHA}','rb').read()).hexdigest())\"",
    f"python3 -I /tmp/quick.py samples/{SHA}",
    f"strings -n 8 samples/open/{SHA}",
    f"file samples/open/{SHA}",
    f"strings -n 8 samples/{SHA} | head -50",
    f"xxd -l 64 samples/{SHA}",
    f"innoextract -l samples/open/{SHA}",
    f"7z x -ocases/{SHA}/sandbox/out/extract samples/open/{SHA}",
    f"python3 -I cases/{SHA}/scratch/xor.py",
    f"pwsh cases/{SHA}/sandbox/out/stage2.ps1",
    "cat .env",
    "cti-team repythonnet purge",
    "cti-team session",
    "cat secrets/cti-team.env",
    "grep KEY secrets/token",
    "grep KEY tools/virustotal/.env",
    "cat server/karton.env",
    "head .env.local",
    f"ls | xargs wine samples/{SHA}",
]


@pytest.mark.parametrize("command", ALLOWED)
def test_allowed(guard: Guard, command: str) -> None:
    assert guard.classify(command) is None


@pytest.mark.parametrize("command", DENIED)
def test_denied(guard: Guard, command: str) -> None:
    assert guard.classify(command) is not None


def test_absolute_path(guard: Guard, tmp_path: Path) -> None:
    assert guard.classify(f"wine {tmp_path}/samples/{SHA}") is not None


def test_unbalanced_quote_is_refused(guard: Guard) -> None:
    assert guard.classify("echo 'unterminated") is not None


@pytest.mark.parametrize("command,allowed", [
    ("cti-team check design cases/x/casefile.md", True),
    ("cti-team check design a.md && cti-team check integrity abc", True),
    ("cti-team check design a.md; cti-team check stix abc", True),
    ("cti-team check design a.md | tail -5", False),
    ("cti-team check design a.md > out.txt", False),
    ("cti-team check design $(cat x)", False),
    ("cti-team hunt vt --hash abc", False),
    ("cat cases/x/casefile.md", False),
    ("python3 -I script.py", False),
    ("cti-team check design a.md && rm -rf cases", False),
])
def test_checks_only_roles(command, allowed):
    from cti_team.guard import checks_only_reason
    assert (checks_only_reason(command) is None) is allowed


def test_hook_limits_check_only_roles_by_agent_type(monkeypatch, capsys):
    import argparse
    import io
    import json as jsonlib

    from cti_team import guard

    def hook(agent_type, command):
        payload = {"tool_input": {"command": command}, **({"agent_type": agent_type} if agent_type else {})}
        monkeypatch.setattr("sys.stdin", io.StringIO(jsonlib.dumps(payload)))
        return guard.run(argparse.Namespace(hook="claude-code", words=[]), None)

    assert hook("cti-analyst", "cti-team check design casefile.md") == 0
    assert hook("cti-analyst", "ls cases") == 2
    assert hook("cti-analyst", "cti-team check design casefile.md | head") == 2
    assert hook("developer", "ls cases") == 0           # a role with the shell capability
    assert hook("", "ls cases") == 0                    # the main session
    assert hook("Explore", "ls cases") == 0             # not a lab role: the usual rules


HEREDOC_CASES = [
    # the reported bug: an apostrophe in a data here-document
    ("cat >> cases/x/traces/data-trace.md <<'EOF'\nThe CTI analyst's turn: done.\nEOF", True),
    ("cat > notes.md <<EOF\nit's \"fine\" (unbalanced ' in data)\nEOF\necho ok", True),
    ("cat <<-EOF\n\tdon't\n\tEOF", True),
    ("cat <<A <<B\nfirst's\nA\nsecond's\nB", True),
    # the body read as code by an interpreter
    (f"python3 - <<'EOF'\nexec(open('samples/{SHA}').read())\nEOF", False),
    (f"python3 <<EOF\nimport subprocess; subprocess.run(['samples/{SHA}'])\nEOF", False),
    (f"bash <<'EOF'\nsamples/{SHA}\nEOF", False),
    (f"sudo bash <<'EOF'\nchmod +x samples/{SHA}\nEOF", False),
    (f"python3 - <<'EOF'\nprint(open('samples/{SHA}','rb').read(4))\nEOF", False),
    # a here-document never hides the commands after it
    (f"cat <<EOF\ndata\nEOF\nsamples/{SHA}", False),
    # a << inside quotes or a comment is not a here-document
    (f"echo '<<X'\nsamples/{SHA}\nX", False),
    (f"echo \"a <<X b\"\nsamples/{SHA}\nX", False),
    (f"# notes <<X\nsamples/{SHA}\nX", False),
    ("cat <<< 'here string'", True),
]


@pytest.mark.parametrize("command,allowed", HEREDOC_CASES)
def test_here_documents(guard: Guard, command: str, allowed: bool) -> None:
    assert (guard.classify(command) is None) is allowed, guard.classify(command)
