# The case-based checks: the rule file and the bundle of a case against its casefile.md.

import argparse
import json

import pytest

from cti_team import check
from cti_team._lib.layout import workspace_layout

SHA = "ab" * 32
CLEAR = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
AMBER = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
CASEFILE = f"""# _{SHA[:12]} ({SHA[:12]})

| Field | Value |
|---|---|
| Family reference | _{SHA[:12]} (temporary) |

## Indicators of compromise

**Sample hashes**

| Type | Value (defanged) | Context | Source | Confidence |
|---|---|---|---|---|
| sha256 | {SHA} | the sample | PE | high |

**Network**

| Type | Value (defanged) | Context | Source | Confidence |
|---|---|---|---|---|
| domain | `c2[.]example[.]com` | live C2 | R1 | high |

## Detection and hunting

| Type | Value (defanged) | Relation | Source | Confidence |
|---|---|---|---|---|
| domain | hunted[.]example[.]org | sibling | URLhaus (external) | low |
"""


def marking(identifier: str, name: str) -> dict:
    return {"type": "marking-definition", "id": identifier, "name": name}


def write_bundle(folder, objects: list[dict], name: str = "bundle.json") -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(json.dumps({"type": "bundle", "objects": objects}))


@pytest.fixture
def case(tmp_path):
    (tmp_path / "cti-team.toml").write_text('[org]\nname = "acme"\n')
    folder = tmp_path / "cases" / SHA
    folder.mkdir(parents=True)
    (folder / "casefile.md").write_text(CASEFILE)
    return folder


def run_check(case, *words: str) -> int:
    parser = argparse.ArgumentParser()
    check.add_arguments(parser)
    return check.run(parser.parse_args(list(words)), workspace_layout(case.parents[1]))


SAMPLE = {"type": "file", "id": "file--1", "hashes": {"SHA-256": SHA}, "object_marking_refs": [CLEAR]}
DOMAIN = {"type": "domain-name", "id": "domain-name--1", "value": "c2.example.com",
          "object_marking_refs": [CLEAR]}


def test_indicator_rows_are_refanged_and_exclude_hunting_rows():
    rows = check.read_indicator_rows(CASEFILE)
    assert [(row["type"], row["value"]) for row in rows] == [("sha256", SHA), ("domain", "c2.example.com")]


def test_stix_bundle_matches_the_indicators_tables(case, capsys):
    write_bundle(case / "stix", [marking(CLEAR, "TLP:CLEAR"), SAMPLE, DOMAIN])
    assert run_check(case, "stix", SHA) == 0
    write_bundle(case / "stix", [marking(CLEAR, "TLP:CLEAR"), SAMPLE])
    assert run_check(case, "stix", SHA) == 1                 # the domain row has no object
    hunted = {**DOMAIN, "id": "domain-name--2", "value": "hunted.example.org"}
    write_bundle(case / "stix", [marking(CLEAR, "TLP:CLEAR"), SAMPLE, DOMAIN, hunted])
    assert run_check(case, "stix", SHA) == 1                 # a hunting indicator in the bundle
    assert "not an Indicators row" in capsys.readouterr().out


def test_stix_bundle_is_tlp_clear_only(case):
    amber = {**DOMAIN, "object_marking_refs": [AMBER]}
    write_bundle(case / "stix", [marking(CLEAR, "TLP:CLEAR"), marking(AMBER, "TLP:AMBER"), SAMPLE, amber])
    assert run_check(case, "stix", SHA) == 1                 # a second marking
    unmarked = {key: value for key, value in DOMAIN.items() if key != "object_marking_refs"}
    write_bundle(case / "stix", [marking(CLEAR, "TLP:CLEAR"), SAMPLE, unmarked])
    assert run_check(case, "stix", SHA) == 1                 # an object with no marking


def test_stix_needs_one_bundle_file(case):
    assert run_check(case, "stix", SHA) == 1                 # bundle.json missing
    write_bundle(case / "stix", [marking(CLEAR, "TLP:CLEAR"), SAMPLE, DOMAIN])
    write_bundle(case / "stix", [marking(CLEAR, "TLP:CLEAR"), SAMPLE], name="bundle_TLP-AMBER.json")
    assert run_check(case, "stix", SHA) == 1                 # one bundle file per case


RULE = """rule %s : family
{
    meta:
        author = "acme"
        level = "family"
        sample_sha256 = "%s"
        confidence = "high"
    strings:
        // decoding routine, immediates wildcarded
        $code = { 8B ?? ?? 33 ?? 69 ?? ?? ?? ?? ?? }
    condition:
        $code
}
"""


def test_yara_rule_file_of_a_case(case):
    folder = case / "yara"
    folder.mkdir()
    (folder / f"{SHA[:12]}.yar").write_text(RULE % (f"sample_{SHA[:12]}_family_decoder", SHA))
    assert run_check(case, "yara", SHA) == 0
    (folder / f"{SHA[:12]}.yar").write_text(RULE % ("Other_family_decoder", SHA))
    assert run_check(case, "yara", SHA) == 1                 # the name lacks the case prefix
    (folder / f"{SHA[:12]}.yar").write_text(RULE % (f"sample_{SHA[:12]}_family_decoder", SHA))
    (folder / "extra.yar").write_text("")
    assert run_check(case, "yara", SHA) == 1                 # one rule file per case
