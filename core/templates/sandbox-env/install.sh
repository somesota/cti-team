#!/usr/bin/env bash
# Build the one workstation venv of this workspace: stix/.venv, for the bundle scripts of /stix.
# The developer's scripts do not use a venv here: they run in the sandbox image
# (`cti-team sandbox build`, then `cti-team sandbox run`).
# Usage: sandbox-env/install.sh        (no arguments)
# Exit: non-zero on any failure. Safe to re-run: the venv is recreated.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ "$#" -eq 0 ] || { echo "usage: install.sh (no arguments)" >&2; exit 2; }
# uv supplies the Python (a system one if it fits, else its own download); without uv a
# python3.12 on PATH does. Another version: SANDBOX_PYTHON=3.13 sandbox-env/install.sh
version="${SANDBOX_PYTHON:-3.12}"
if command -v uv >/dev/null; then
  make_venv() { uv venv --quiet --seed --python "$version" "$1"; }
elif command -v "python$version" >/dev/null; then
  make_venv() { "python$version" -m venv "$1"; }
else
  echo "need uv (it fetches Python $version itself) or python$version on PATH; the system python3 is not used" >&2
  exit 1
fi

rm -rf "$here/stix/.venv"
make_venv "$here/stix/.venv"
"$here/stix/.venv/bin/pip" install --require-virtualenv --no-cache-dir -r "$here/stix/requirements.txt"
"$here/stix/.venv/bin/python" -I -c "import importlib.metadata as m, stix2, markdown; print(f\"stix2=={m.version('stix2')} markdown=={m.version('markdown')}\")"
echo "ready: sandbox-env/stix/.venv"
