"""The sandbox command line: what a run mounts, that the network is off by default, what it refuses."""

from pathlib import Path

import pytest

from cti_team import sandbox
from cti_team._lib.layout import workspace_layout
from cti_team.guard import Guard

SHA = "a" * 64
OTHER = "b" * 64


@pytest.fixture()
def layout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for folder in (f"cases/{SHA}/sandbox/out", f"cases/{OTHER}", "samples/open",
                   "modules/extractors/acme/fam/tests"):
        (tmp_path / folder).mkdir(parents=True)
    (tmp_path / "cases" / SHA / "sandbox" / "decrypt.py").write_text("print(1)\n")
    (tmp_path / "cases" / SHA / "sandbox" / "out" / "decoded.py").write_text("print(1)\n")
    (tmp_path / "samples" / "open" / SHA).write_bytes(b"MZ")
    module = tmp_path / "modules" / "extractors" / "acme" / "fam"
    (module / "requirements.txt").write_text("maco==1.4.0\n")
    (module / "fam_extractor.py").write_text("print(1)\n")
    (module / "tests" / "make_fixture.py").write_text("print(1)\n")
    monkeypatch.chdir(tmp_path)
    return workspace_layout(tmp_path)


def mounts(command: list[str]) -> dict[str, str]:
    volumes = [command[index + 1] for index, word in enumerate(command) if word == "--volume"]
    return {volume.rsplit(":", 2)[0]: volume.rsplit(":", 1)[1] for volume in volumes}


def test_a_case_script_runs_offline_and_sees_only_its_case(layout):
    command = sandbox.run_command(layout, [f"cases/{SHA}/sandbox/decrypt.py", f"samples/open/{SHA}"])
    root = layout.root
    assert command[command.index("--network") + 1] == "none"
    assert "--read-only" in command and command[command.index("--cap-drop") + 1] == "ALL"
    assert mounts(command) == {str(root / "samples" / "open"): "ro", str(root / "cases" / SHA): "ro",
                               str(root / "cases" / SHA / "sandbox"): "rw"}
    assert command[-4:] == ["python", "-I", str(root / "cases" / SHA / "sandbox" / "decrypt.py"),
                            f"samples/open/{SHA}"]


def test_network_is_on_only_by_configuration(layout):
    layout.config["sandbox"] = {"network": True}
    command = sandbox.run_command(layout, [f"cases/{SHA}/sandbox/decrypt.py"])
    assert command[command.index("--network") + 1] == "bridge"


def test_a_module_script_uses_the_module_venv_and_a_named_case(layout):
    module = layout.root / "modules" / "extractors" / "acme" / "fam"
    with pytest.raises(sandbox.SandboxError, match="no .venv yet"):
        sandbox.run_command(layout, [str(module / "fam_extractor.py")])
    (module / ".venv").mkdir()
    (module / ".venv" / "pyvenv.cfg").write_text("")
    command = sandbox.run_command(layout, [str(module / "tests" / "make_fixture.py")], case="aaaa")
    assert str(module / ".venv" / "bin" / "python") in command
    assert mounts(command)[str(module)] == "rw"
    assert mounts(command)[str(layout.root / "cases" / SHA / "sandbox")] == "rw"
    assert str(layout.root / "cases" / OTHER) not in mounts(command)
    tool = sandbox.run_command(layout, [str(module), "fixture.bin", "--pretty"], tool="maco")
    assert tool[-4:] == [str(module / ".venv" / "bin" / "maco"), str(module), "fixture.bin", "--pretty"]


def test_a_venv_is_built_offline_without_any_sample(layout):
    module = layout.root / "modules" / "extractors" / "acme" / "fam"
    install = sandbox.venv_commands(layout, str(module))[1]
    assert mounts(install) == {str(module): "rw"}
    assert install[install.index("--network") + 1] == "none" and "--no-index" in install


@pytest.mark.parametrize("words, reason", [
    ([f"samples/open/{SHA}"], "Rule 0"),
    ([f"cases/{SHA}/sandbox/out/decoded.py"], "Rule 0"),
    (["/etc/passwd"], "outside the workspace"),
    ([f"cases/{SHA}/casefile.md"], "sandbox/"),
    ([f"cases/{SHA}/sandbox/missing.py"], "not a .py file"),
    (["modules/extractors/acme/loose.py"], "requirements.txt"),
    ([], "name the script"),
])
def test_refusals(layout, words, reason):
    with pytest.raises(sandbox.SandboxError, match=reason):
        sandbox.run_command(layout, words)


def test_the_build_context_holds_the_pins_and_the_lock_as_constraints(layout, tmp_path):
    context = tmp_path / "context"
    context.mkdir()
    assert not sandbox.build_context(layout, context)
    pins = (context / "requirements.txt").read_text()
    assert "pefile==" in pins and "unicorn==" in pins and "malduck" not in pins
    assert (context / "constraints.txt").read_text() == ""
    (layout.root / "sandbox-env" / "pipeline.lock").write_text("pefile==2024.8.26\n")
    assert sandbox.build_context(layout, context)
    assert (context / "constraints.txt").read_text() == "pefile==2024.8.26\n"
    assert (layout.root / "sandbox-env" / "Dockerfile").is_file()


def test_the_guard_sends_lab_scripts_to_the_sandbox(layout):
    guard = Guard(layout, cwd=layout.root)
    assert "cti-team sandbox run" in guard.classify(f"python3 -I cases/{SHA}/sandbox/decrypt.py")
    assert guard.classify("sandbox-env/.venv/bin/python -I " + f"cases/{SHA}/sandbox/decrypt.py")
    assert guard.classify(f"cti-team sandbox run cases/{SHA}/sandbox/decrypt.py") is None


def test_a_scratch_check_writes_only_in_scratch(layout):
    scratch = layout.root / "cases" / SHA / "scratch"
    scratch.mkdir()
    (scratch / "xor.py").write_text("print(1)\n")
    command = sandbox.run_command(layout, [f"cases/{SHA}/scratch/xor.py", f"samples/open/{SHA}"])
    assert mounts(command)[str(scratch)] == "rw"
    assert str(layout.root / "cases" / SHA / "sandbox") not in mounts(command)
    assert command[command.index("--network") + 1] == "none"


def test_a_static_tool_runs_on_a_named_case(layout):
    command = sandbox.run_command(layout, ["l", f"samples/open/{SHA}"], case=SHA[:12], tool="7z")
    assert command[-3:] == ["7z", "l", f"samples/open/{SHA}"]
    assert mounts(command)[str(layout.root / "cases" / SHA / "sandbox")] == "rw"
    assert command[command.index("--network") + 1] == "none"
    with pytest.raises(sandbox.SandboxError):
        sandbox.run_command(layout, ["l", f"samples/open/{SHA}"], tool="7z")


def test_a_tool_keeps_its_own_options():
    from cti_team.main import build_parser, sandbox_tool_words
    words = sandbox_tool_words(["sandbox", "run", "--case", SHA, "--tool", "innoextract", "-l", "x"])
    assert build_parser().parse_args(words).words == ["--", "-l", "x"]


def test_a_container_is_named_after_its_case_and_kind(layout):
    scratch = layout.root / "cases" / SHA / "scratch"
    scratch.mkdir()
    (scratch / "peek.py").write_text("print(1)\n")
    check = sandbox.plan_run(layout, [f"cases/{SHA}/scratch/peek.py"])
    tool = sandbox.plan_run(layout, ["l", f"samples/open/{SHA}"], case="aaaa", tool="7z")
    assert (check.case, check.label) == (layout.root / "cases" / SHA, "scratch")
    assert (tool.case, tool.label) == (layout.root / "cases" / SHA, "7z")
    name = sandbox.container_name(check.case, check.label)
    assert name.startswith("cti-team-sandbox-aaaaaaaa-scratch-")
    assert name != sandbox.container_name(check.case, "scratch")
    assert sandbox.container_name(None, "my fam").startswith("cti-team-sandbox-module-my_fam-")
    command = sandbox.named(check.command, name)
    assert command[:4] == ["docker", "run", "--name", name] and command[4:] == check.command[2:]


def test_a_run_on_a_case_is_logged_in_its_traces(layout):
    case = layout.root / "cases" / SHA
    sandbox.log_run(case, "cti-team-sandbox-aaaaaaaa-sandbox-0000", ["decrypt.py", "two\nlines"], False, 0.0, 3)
    sandbox.log_run(case, "cti-team-sandbox-aaaaaaaa-7z-0001", ["l"], True, 0.0, 0)
    first, second = (case / "traces" / "sandbox-runs.log").read_text().splitlines()
    assert first.startswith("1970-01-01T00:00:00Z") and "exit=3" in first and "net=off" in first
    assert first.endswith("cti-team-sandbox-aaaaaaaa-sandbox-0000  decrypt.py two lines")
    assert "net=on" in second and second.endswith("-7z-0001  l")
