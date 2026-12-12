"""Stored samples: zip with password `infected`, open copies, packed extract folders."""

import argparse
import hashlib
import shutil
import zipfile

import pytest

from cti_team import guard, init, sample, upgrade
from cti_team._lib import samplestore as store
from cti_team._lib.layout import workspace_layout

pytestmark = pytest.mark.skipif(shutil.which("7z") is None, reason="7z is needed to write encrypted zips")
DATA = b"MZ" + bytes(range(256)) * 4
SHA = hashlib.sha256(DATA).hexdigest()


@pytest.fixture
def layout(tmp_path):
    init.run(argparse.Namespace(folder=str(tmp_path / "ws"), org="acme"), None)
    return workspace_layout(tmp_path / "ws")


def test_add_open_close(layout, tmp_path):
    source = tmp_path / "payload.bin"
    source.write_bytes(DATA)
    assert store.add(layout.samples, source) == (SHA, True)
    assert store.add(layout.samples, source) == (SHA, False)
    archive = layout.samples / f"{SHA}.zip"
    with zipfile.ZipFile(archive) as handle:
        assert handle.namelist() == [SHA]
        assert handle.infolist()[0].flag_bits & 0x1                 # encrypted
        with pytest.raises(RuntimeError):
            handle.read(SHA)                                         # no password, no bytes
        assert handle.read(SHA, pwd=b"infected") == DATA
    opened = store.open_sample(layout.samples, SHA)
    assert opened == layout.samples / "open" / SHA and opened.read_bytes() == DATA
    assert opened.stat().st_mode & 0o777 == 0o440
    assert store.read(layout.samples, SHA) == DATA
    assert store.close_sample(layout.samples, SHA) and not opened.exists()
    assert store.read(layout.samples, SHA) == DATA                  # from the zip


def test_command_packs_and_restores_the_extract_folder(layout, tmp_path):
    source = tmp_path / "s"
    source.write_bytes(DATA)
    assert sample.run(argparse.Namespace(action="add", file=[str(source)]), layout) == 0
    extract = layout.cases / SHA / "sandbox" / "out" / "extract"
    (extract / "app").mkdir(parents=True)
    (extract / "app" / "setup.exe").write_bytes(b"MZ inner")
    assert sample.run(argparse.Namespace(action="open", sha256=[SHA[:12]]), layout) == 0
    assert sample.run(argparse.Namespace(action="close", sha256=[], all=True), layout) == 0
    assert not extract.exists() and extract.with_suffix(".zip").is_file()
    assert not (layout.samples / "open" / SHA).exists()
    assert sample.run(argparse.Namespace(action="open", sha256=[SHA]), layout) == 0
    assert (extract / "app" / "setup.exe").read_bytes() == b"MZ inner"
    assert (extract / "app" / "setup.exe").stat().st_mode & 0o777 == 0o440


def test_upgrade_zips_plain_samples(layout):
    plain = layout.samples / SHA
    plain.write_bytes(DATA)
    assert upgrade.run(argparse.Namespace(apply=False), layout) == 0 and plain.exists()
    assert upgrade.run(argparse.Namespace(apply=True), layout) == 0
    assert not plain.exists() and store.read(layout.samples, SHA) == DATA
    assert upgrade.run(argparse.Namespace(apply=True), layout) == 0


@pytest.mark.parametrize("command, allowed", [
    (f"unzip -P infected samples/{SHA}.zip", False),
    (f"7z x -pinfected samples/{SHA}.zip", False),
    (f"7z e samples/{SHA}.zip -oX", False),
    (f"7z l samples/{SHA}.zip", True),
    (f"unzip -l samples/{SHA}.zip", True),
    (f"cti-team sample open {SHA}", True),
    (f"7z x cases/{SHA}/sandbox/out/extract.zip", False),
])
def test_guard_refuses_hand_extraction(layout, command, allowed):
    assert (guard.Guard(layout, cwd=layout.root).classify(command) is None) is allowed


