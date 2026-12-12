# How samples are stored: `samples/<sha256>.zip`, one entry named `<sha256>`, ZipCrypto, password
# `infected` (the common convention: it prevents accidents, it is not a secret). A plain copy exists
# only while a phase works on it, as `samples/open/<sha256>` (same noexec mount, mode 0440).
#
# Writing an encrypted zip needs `7z` (the standard library cannot). Reading uses `7z` too, since the
# standard library decrypts ZipCrypto at about 1 MB/s; it is the fallback when `7z` is missing.
# Nothing here executes a sample: bytes are read, hashed and written, never run.

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

PASSWORD = "infected"
OPEN_FOLDER = "open"
SHA256_NAME = re.compile(r"^[0-9a-f]{64}$")
SEVEN_ZIP = "7z"


# A sample cannot be stored, read or opened: the message says why.
class StoreError(Exception):
    pass


def zip_path(samples: Path, sha256: str) -> Path:
    return samples / f"{sha256}.zip"


def open_path(samples: Path, sha256: str) -> Path:
    return samples / OPEN_FOLDER / sha256


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_of_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# SHA256 of every zipped sample.
def stored(samples: Path) -> list[str]:
    return sorted(path.name[:-4] for path in samples.glob("*.zip") if SHA256_NAME.match(path.name[:-4]))


# Plain samples left in samples/ itself (not zipped yet): older workspaces.
def plain_files(samples: Path) -> list[Path]:
    return sorted(path for path in samples.iterdir() if path.is_file() and SHA256_NAME.match(path.name))


# The full SHA256 of a stored sample from a unique prefix.
def resolve(samples: Path, prefix: str) -> str:
    prefix = prefix.lower()
    names = {name for name in stored(samples) if name.startswith(prefix)}
    names |= {path.name for path in plain_files(samples) if path.name.startswith(prefix)}
    if len(names) != 1:
        raise StoreError(f"{len(names)} samples match '{prefix}'")
    return names.pop()


# The bytes of a sample: its open copy, else its zip, else an older plain file.
def read(samples: Path, sha256: str) -> bytes:
    for path in (open_path(samples, sha256), samples / sha256):
        if path.is_file():
            return path.read_bytes()
    return read_zip_only(samples, sha256)


def read_zip_only(samples: Path, sha256: str) -> bytes:
    archive = zip_path(samples, sha256)
    if not archive.is_file():
        raise StoreError(f"samples/{sha256[:12]}... not stored")
    if shutil.which(SEVEN_ZIP):
        done = subprocess.run([SEVEN_ZIP, "x", "-so", f"-p{PASSWORD}", "--", str(archive), sha256],
                              capture_output=True, check=False)
        if done.returncode == 0:
            return done.stdout
        raise StoreError(f"{archive.name}: 7z failed: {done.stderr.decode(errors='replace').strip()[:200]}")
    with zipfile.ZipFile(archive) as handle:
        return handle.read(sha256, pwd=PASSWORD.encode())


# Zip one file as `entry`, encrypted, then check that the zip gives back the same bytes.
def write_zip(source: Path, archive: Path, entry: str) -> None:
    if not shutil.which(SEVEN_ZIP):
        raise StoreError("7z not found: it is needed to write password-protected zips (install p7zip)")
    expected = sha256_of_file(source)
    with tempfile.TemporaryDirectory(dir=archive.parent) as work:
        staged = Path(work) / entry
        shutil.copyfile(source, staged)
        partial = Path(work) / "partial.zip"
        done = subprocess.run([SEVEN_ZIP, "a", "-tzip", "-mem=ZipCrypto", f"-p{PASSWORD}", "-bso0", "-bsp0",
                               "--", str(partial), entry], cwd=work, capture_output=True, check=False)
        if done.returncode != 0:
            raise StoreError(f"7z failed on {source.name}: {done.stderr.decode(errors='replace').strip()[:200]}")
        check = subprocess.run([SEVEN_ZIP, "x", "-so", f"-p{PASSWORD}", "--", str(partial), entry],
                               capture_output=True, check=False)
        if check.returncode != 0 or sha256_of(check.stdout) != expected:
            raise StoreError(f"{archive.name}: the new zip does not give back the original bytes")
        os.chmod(partial, 0o440)
        partial.replace(archive)


# Store a file as a sample. Returns (sha256, True if newly stored).
def add(samples: Path, source: Path) -> tuple[str, bool]:
    sha256 = sha256_of_file(source)
    archive = zip_path(samples, sha256)
    if archive.is_file():
        return sha256, False
    write_zip(source, archive, sha256)
    return sha256, True


# Write the plain copy to samples/open/<sha256> (0440), checked against its name.
def open_sample(samples: Path, sha256: str) -> Path:
    target = open_path(samples, sha256)
    if target.is_file() and sha256_of_file(target) == sha256:
        return target
    plain = samples / sha256
    data = plain.read_bytes() if plain.is_file() else read_zip_only(samples, sha256)
    if sha256_of(data) != sha256:
        raise StoreError(f"samples/{sha256[:12]}...: content does not hash to its name")
    target.parent.mkdir(mode=0o750, exist_ok=True)
    if target.exists():
        target.chmod(0o640)
        target.unlink()
    target.write_bytes(data)
    target.chmod(0o440)
    return target


# Delete the plain copy, only when the zip holds the same bytes. True if a copy was deleted.
def close_sample(samples: Path, sha256: str) -> bool:
    target = open_path(samples, sha256)
    if not target.is_file():
        return False
    if not zip_path(samples, sha256).is_file():
        raise StoreError(f"open/{sha256[:12]}... has no zip: run `cti-team sample add` on it first")
    target.chmod(0o640)
    target.unlink()
    return True


# Zip a folder of extracted, sample-derived files (encrypted) and delete it after a check.
def pack_folder(folder: Path, archive: Path) -> None:
    if not shutil.which(SEVEN_ZIP):
        raise StoreError("7z not found: it is needed to write password-protected zips (install p7zip)")
    files = sorted(path.relative_to(folder).as_posix() for path in folder.rglob("*") if path.is_file())
    partial = archive.with_name(archive.name + ".partial")
    partial.unlink(missing_ok=True)
    done = subprocess.run([SEVEN_ZIP, "a", "-tzip", "-mem=ZipCrypto", f"-p{PASSWORD}", "-bso0", "-bsp0",
                           "--", str(partial), "."], cwd=folder, capture_output=True, check=False)
    if done.returncode != 0:
        raise StoreError(f"7z failed on {folder}: {done.stderr.decode(errors='replace').strip()[:200]}")
    with zipfile.ZipFile(partial) as handle:
        listed = sorted(info.filename for info in handle.infolist() if not info.is_dir())
    if listed != files:
        partial.unlink()
        raise StoreError(f"{archive.name}: the zip does not list every file of {folder.name}/")
    os.chmod(partial, 0o440)
    partial.replace(archive)
    for path in [folder, *folder.rglob("*")]:
        if path.is_dir() and not path.is_symlink():
            path.chmod(0o750)
    shutil.rmtree(folder)


# Restore a packed folder (files 0440, never executable).
def unpack_folder(archive: Path, folder: Path) -> None:
    if not shutil.which(SEVEN_ZIP):
        raise StoreError("7z not found")
    folder.mkdir(mode=0o750, parents=True, exist_ok=True)
    done = subprocess.run([SEVEN_ZIP, "x", f"-p{PASSWORD}", "-y", "-bso0", "-bsp0", f"-o{folder}",
                           "--", str(archive)], capture_output=True, check=False)
    if done.returncode != 0:
        raise StoreError(f"7z failed on {archive.name}: {done.stderr.decode(errors='replace').strip()[:200]}")
    for path in folder.rglob("*"):
        if path.is_file() and not path.is_symlink():
            path.chmod(0o440)
