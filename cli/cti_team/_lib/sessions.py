# Sessions started with `cti-team session`: each one claims its own container addresses.
#
# Two assistant sessions that read the same `.mcp.json` reach the same reverse-engineering
# container. A session started by `cti-team session` gets addresses of its own instead: it claims
# one free /29 per container tool, and its claim says so to every `cti-team` command it runs
# (the variable CTI_TEAM_SESSION). The containers of a session carry its id in their names.
#
#     <state>/cti-team/sessions/<id>.json        the claim: process, workspace, addresses, open samples
#     <state>/cti-team/sessions/<id>.mcp.json    the tool servers of that session, given to the assistant
#
# <state> is $XDG_STATE_HOME, else ~/.local/state: one registry for the machine, so that sessions
# of two workspaces never claim the same address. A claim whose process is gone is stale: the next
# reader deletes it. Docker cannot say which addresses are taken, because a container only exists
# while a role works in it; the claim covers the time between.

from __future__ import annotations

import contextlib
import fcntl
import ipaddress
import json
import os
import re
import secrets
import time
from pathlib import Path
from urllib.parse import urlparse

ENV = "CTI_TEAM_SESSION"
ID = re.compile(r"^[0-9a-f]{6}$")
RANGE = "172.31.88.0/24"                   # where the /29 of a session is taken, unless [sessions] range says otherwise


# No free address is left in the range: the message says so.
class SessionError(Exception):
    pass


def folder() -> Path:
    state = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(state) / "cti-team" / "sessions"


def claim_path(session: str) -> Path:
    return folder() / f"{session}.json"


def mcp_path(session: str) -> Path:
    return folder() / f"{session}.mcp.json"


# The id of the session this command runs in, or None outside one.
def current_id() -> str | None:
    session = os.environ.get(ENV, "")
    return session if ID.match(session) else None


# What a container or a compose project of this session adds to its name: "" outside a session.
def suffix() -> str:
    session = current_id()
    return f"-{session}" if session else ""


def read(session: str) -> dict | None:
    try:
        claim = json.loads(claim_path(session).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return claim if isinstance(claim, dict) else None


def write(claim: dict) -> None:
    folder().mkdir(mode=0o700, parents=True, exist_ok=True)
    partial = claim_path(claim["id"]).with_suffix(".tmp")
    partial.write_text(json.dumps(claim, indent=2) + "\n", encoding="utf-8")
    partial.replace(claim_path(claim["id"]))


def current() -> dict | None:
    session = current_id()
    return read(session) if session else None


def alive(claim: dict) -> bool:
    try:
        os.kill(int(claim.get("pid", 0)), 0)
    except PermissionError:
        return True
    except (OSError, ValueError):
        return False
    return True


# One writer at a time: a claim is read, changed and written under this lock.
@contextlib.contextmanager
def locked():
    folder().mkdir(mode=0o700, parents=True, exist_ok=True)
    with (folder() / "lock").open("w") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def release(session: str) -> None:
    for path in (claim_path(session), mcp_path(session)):
        path.unlink(missing_ok=True)


# The claims whose process still runs. A stale one is deleted on the way.
def live() -> list[dict]:
    found = []
    if not folder().is_dir():
        return found
    for path in sorted(folder().glob("*.json")):
        if not ID.match(path.stem):
            continue
        claim = read(path.stem)
        if claim is not None and alive(claim):
            found.append(claim)
        else:
            release(path.stem)
    return found


# The address this session claimed for a tool, or None (no session, or a tool it did not claim).
def address(tool: str) -> str | None:
    claim = current()
    return (claim or {}).get("addresses", {}).get(tool)


# `url` with the session's address for that tool in place of its host. Unchanged outside a session.
def with_address(tool: str, url: str) -> str:
    claimed = address(tool)
    if not claimed or not isinstance(url, str):
        return url
    parsed = urlparse(url)
    return parsed._replace(netloc=f"{claimed}:{parsed.port}" if parsed.port else claimed).geturl()


def block_of(url: str) -> ipaddress.IPv4Network | None:
    try:
        return ipaddress.ip_network(f"{urlparse(url).hostname}/29", strict=False)
    except ValueError:
        return None


# Claim one free /29 per tool and write the claim. `bases` gives each tool's url in the workspace
# (never handed out: a session started without `cti-team session` uses it); `taken` the networks
# Docker already has. Call under `locked()`.
def allocate(root: Path, bases: dict[str, str], taken: list, pool: str = RANGE) -> dict:
    used = [block for block in map(block_of, bases.values()) if block is not None]
    for claim in live():
        used += [ipaddress.ip_network(f"{value}/29", strict=False) for value in claim.get("addresses", {}).values()]
    used += [network for network in taken if network.version == 4]
    free = (block for block in ipaddress.ip_network(pool).subnets(new_prefix=29)
            if not any(block.overlaps(other) for other in used))
    addresses = {}
    for tool in bases:
        block = next(free, None)
        if block is None:
            raise SessionError(f"no free address left in {pool} for {tool}: end a session (cti-team session --list), "
                               "or widen [sessions] range in cti-team.toml")
        addresses[tool] = str(block.network_address + 2)
    session = secrets.token_hex(3)
    while claim_path(session).exists():
        session = secrets.token_hex(3)
    claim = {"id": session, "pid": os.getpid(), "workspace": str(root.resolve()),
             "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "addresses": addresses, "opened": []}
    write(claim)
    return claim


# The samples this session opened, or None outside a session.
def opened() -> list[str] | None:
    claim = current()
    return None if claim is None else list(claim.get("opened", []))


# Add or remove a sample in this session's list of open samples. Nothing outside a session.
def note_sample(sha256: str, is_open: bool) -> None:
    if current_id() is None:
        return
    with locked():
        claim = current()
        if claim is None:
            return
        names = [name for name in claim.get("opened", []) if name != sha256]
        claim["opened"] = [*names, sha256] if is_open else names
        write(claim)


# The samples of this workspace that another running session has open.
def opened_elsewhere(root: Path) -> set[str]:
    mine, workspace = current_id(), str(root.resolve())
    return {name for claim in live() if claim.get("id") != mine and claim.get("workspace") == workspace
            for name in claim.get("opened", [])}
