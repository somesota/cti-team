"""cti-team upgrade: the two renamed files and their mentions."""

import argparse

from cti_team import init, upgrade
from cti_team._lib.layout import workspace_layout


def test_upgrade_renames_and_rewrites(tmp_path):
    root = tmp_path / "lab"
    init.run(argparse.Namespace(folder=str(root), org="acme"), None)
    case = root / "cases" / ("a" * 64)
    (case / "traces").mkdir(parents=True)
    (case / "summary.md").write_text("# Case\n")
    (case / "traces" / "cti-trace.md").write_text(
        "Updated summary.md; see reports/X/report.md.\nRan somesota check csv; org somesota.\n")
    (case / "sandbox" / "out").mkdir(parents=True)
    (case / "sandbox" / "out" / "decoded.txt").write_text("summary.md from the sample\n")
    family = root / "reports" / "X"
    (family / "stix").mkdir(parents=True)
    (family / "report.md").write_text("# X\nNot writer-task-report.md.\n")
    (family / "stix" / "build_bundle.py").write_text('REPORT = "report.md"\n')
    layout = workspace_layout(root)

    assert upgrade.run(argparse.Namespace(apply=False), layout) == 0
    assert (case / "summary.md").exists()                       # dry run changes nothing

    assert upgrade.run(argparse.Namespace(apply=True), layout) == 0
    assert (case / "casefile.md").read_text() == "# Case\n" and not (case / "summary.md").exists()
    assert (family / "writeup.md").read_text() == "# X\nNot writer-task-report.md.\n"
    assert (case / "traces" / "cti-trace.md").read_text() == (
        "Updated casefile.md; see reports/X/writeup.md.\nRan cti-team check csv; org somesota.\n")
    assert (family / "stix" / "build_bundle.py").read_text() == 'REPORT = "writeup.md"\n'
    assert (case / "sandbox" / "out" / "decoded.txt").read_text() == "summary.md from the sample\n"
    assert upgrade.run(argparse.Namespace(apply=True), layout) == 0   # again: nothing to do


def test_upgrade_reports_a_conflict(tmp_path):
    root = tmp_path / "lab"
    init.run(argparse.Namespace(folder=str(root), org="acme"), None)
    case = root / "cases" / ("b" * 64)
    case.mkdir(parents=True)
    (case / "summary.md").write_text("old\n")
    (case / "casefile.md").write_text("new\n")
    assert upgrade.run(argparse.Namespace(apply=True), workspace_layout(root)) == 1
    assert (case / "summary.md").read_text() == "old\n"
