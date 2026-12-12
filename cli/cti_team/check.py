"""Read-only checks of the lab files, run by the skills and by hand.

Every check reads text files and JSON as data and hashes samples with hashlib.
It never opens a sample in anything that executes, never writes a file and never
contacts a host. Output: one line per check, `ok`, `FAIL` or `warn`, then a summary.
Exit code 0 when no check failed, 1 otherwise, 2 on bad arguments.

    cti-team check integrity <sha256>
    cti-team check yara <sha256> [--samples]
    cti-team check stix <sha256>
    cti-team check design <file.md> [--quiet]

    integrity  sample hash, bare names in samples/, non-empty case files, listed payloads present
    yara       the rule file of a case (cases/<sha256>/yara/): file name, rule names, meta,
               internal references (--samples: also the referenced samples and the SHA256 of
               the file)
    stix       the bundle of a case (cases/<sha256>/stix/bundle.json) against the Indicators
               tables of its casefile.md: one file, TLP:CLEAR only, values both ways, no YARA
    design     layout and readability of a casefile.md against the report design
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from cti_team._lib import report_design, samplestore
from cti_team._lib.layout import Layout

# Set by run(): the tree being checked. Checks read their paths from it, never from a constant.
LAYOUT: Layout = None  # type: ignore[assignment]

SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
SHA256_IN_TEXT = re.compile(r"\b[0-9a-fA-F]{64}\b")
INTERNAL_NAME_PATTERN = re.compile(r"^[A-Z][a-z0-9]*(?:[A-Z][a-z0-9]*)*$")

BUNDLE_NAME = "bundle.json"
# The only marking of a bundle: the lab sets no other level, markings are managed in OpenCTI.
TLP_CLEAR_MARKINGS = (
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",       # OpenCTI
    "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",       # STIX 2.1
)
# Rows a user decision keeps out of the bundle.
TYPES_KEPT_OUT_OF_STIX = ("sha512",)

# Internal references never allowed in text that leaves the lab (YARA comments and meta).
INTERNAL_REFERENCE_PATTERNS = [
    (r"\bkb/", "lab path kb/"),
    (r"/opt/", "lab path /opt/"),
    (r"python_sandbox", "lab path python_sandbox"),
    (r"\bsamples/", "lab path samples/"),
    (r"-trace\.md", "trace file name"),
    (r"\b(casefile|summary)\.md", "lab case file"),
    (r"config\.json", "lab file config.json"),
    (r"\b\w+\.py\b", "script name"),
    (r"127\.0\.0\.1|localhost", "internal host"),
    (r"\[(RE|DEV|HUNT|YARA|DATA|STIX|CTI|WRITER)\]", "agent prefix"),
    (r"\b_[0-9a-f]{12}\b", "temporary name"),
]
# Folder names of a v2 workspace, checked in addition when the layout is a workspace.
WORKSPACE_REFERENCE_PATTERNS = [
    (r"\bcases/", "lab path cases/"),
    (r"\bregistry/", "lab path registry/"),
    (r"(cti-team|somesota)\.toml", "lab file cti-team.toml"),
]
LOG_WORD_PATTERN = r"\b(iteration|ledger|superseded|post-loop|addendum|earlier assessment)\b"
LEDGER_ID_PATTERN = r"\b[QH][0-9]{1,3}\b|\b[Tt]urn [0-9]+"


class Checker:

    def __init__(self) -> None:
        self.failures = 0
        self.warnings = 0

    def ok(self, message: str) -> None:
        print(f"ok    {message}")

    def fail(self, message: str) -> None:
        self.failures += 1
        print(f"FAIL  {message}")

    def warn(self, message: str) -> None:
        self.warnings += 1
        print(f"warn  {message}")

    def check(self, condition: bool, message: str) -> None:
        if condition:
            self.ok(message)
        else:
            self.fail(message)

    def finish(self) -> int:
        print(f"\n{self.failures} failed, {self.warnings} warnings")
        return 1 if self.failures else 0


# ---------------------------------------------------------------- shared helpers

# SHA256 of the stored sample's content (zip, open copy or older plain file); None if absent.
def stored_sample_hash(sha256: str) -> str | None:
    try:
        return samplestore.sha256_of(samplestore.read(LAYOUT.samples, sha256))
    except (samplestore.StoreError, OSError, RuntimeError, KeyError):
        return None


def sha256_of_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_sha256(value: str) -> str:
    value = value.lower()
    if not SHA256_PATTERN.match(value):
        sys.exit(f"error: {value!r} is not a SHA256 (64 hex characters)")
    return value


# Undo the defanging of a report value: the raw form a rule or a bundle holds.
def refanged(value: str) -> str:
    return value.replace("hxxp", "http").replace("[.]", ".").replace("[:]", ":").replace("[://]", "://")


# Cells of one Markdown table line; an escaped pipe stays inside its cell.
def table_cells(line: str) -> list[str]:
    cells = re.split(r"(?<!\\)\|", line.strip().strip("|"))
    return [cell.strip().replace("\\|", "|") for cell in cells]


# The case's report, or None with a failure when it is missing.
def read_casefile(sha256: str, checker: Checker) -> str | None:
    path = LAYOUT.case_dir(sha256) / "casefile.md"
    if not path.is_file():
        checker.fail(f"{LAYOUT.case_label}/{sha256[:12]}/casefile.md missing")
        return None
    return path.read_text(encoding="utf-8")


# Rows of the Indicators tables of a casefile.md: type and raw value of each.
#
# The hunting indicators live in another section and are never read here.
def read_indicator_rows(casefile: str) -> list[dict[str, str]]:
    rows, columns = [], None
    for line in section_text(casefile, "Indicators of compromise").splitlines():
        if not line.lstrip().startswith("|"):
            columns = None
            continue
        cells = table_cells(line)
        if columns is None:
            names = [cell.lower() for cell in cells]
            columns = {key: next((i for i, name in enumerate(names) if name.startswith(key)), None)
                       for key in ("type", "value")}
            continue
        if set(line) <= set("|-: ") or None in (columns["type"], columns["value"]):
            continue
        found = {key: cells[index] if index is not None and index < len(cells) else ""
                 for key, index in columns.items()}
        value = refanged(found["value"].strip("`"))
        if value:
            rows.append({"type": found["type"].lower(), "value": value})
    return rows


# The Family reference of a casefile.md header, without its `(temporary | final)` note.
def family_reference(casefile: str) -> str:
    match = re.search(r"^\|\s*Family reference\s*\|\s*`?([^|`(]+)", casefile, re.MULTILINE)
    return match.group(1).strip() if match else ""


def defanged(value: str) -> str:
    return value.replace("http", "hxxp").replace(".", "[.]")


# Text of the first heading containing `heading_word`, up to the next heading of its level.
def section_text(markdown: str, heading_word: str) -> str:
    match = re.search(rf"^(#+) [^\n]*{heading_word}[^\n]*$", markdown, re.MULTILINE | re.IGNORECASE)
    if not match:
        return ""
    level = len(match.group(1))
    rest = markdown[match.end():]
    end = re.search(rf"^#{{1,{level}}} ", rest, re.MULTILINE)
    return rest[: end.start()] if end else rest


# ---------------------------------------------------------------- integrity

# Sample hash, bare names in samples/, non-empty case files, listed payloads present.
def check_integrity(sha256: str, checker: Checker) -> None:
    checker.check(stored_sample_hash(sha256) == sha256, f"samples/{sha256[:12]} stored, content hashes to its name")

    for path in sorted(LAYOUT.samples.iterdir()):
        if path.is_dir() and path.name == samplestore.OPEN_FOLDER:
            continue
        if path.name.endswith(".zip") and SHA256_PATTERN.match(path.name[:-4]):
            continue
        if SHA256_PATTERN.match(path.name):
            if LAYOUT.case_label != "cases":
                continue                                      # a v1 tree keeps plain samples
            checker.warn(f"samples/{path.name[:12]}...: plain, not zipped (run `cti-team upgrade --apply`)")
        else:
            checker.fail(f"samples/{path.name}: neither <sha256>.zip nor open/")

    label = LAYOUT.case_label
    case_dir = LAYOUT.case_dir(sha256)
    if not case_dir.is_dir():
        checker.fail(f"{label}/{sha256[:12]}/ missing")
        return
    for path in LAYOUT.case_documents(sha256):
        checker.check(path.stat().st_size > 0, f"{label}/{sha256[:12]}/{path.name} non-empty")

    summary_path = case_dir / "casefile.md"
    if not summary_path.is_file():
        return
    derived = section_text(summary_path.read_text(encoding="utf-8"), "Derived artifacts")
    for payload in sorted({match.lower() for match in SHA256_IN_TEXT.findall(derived)} - {sha256}):
        found = stored_sample_hash(payload)
        if found is None:
            checker.warn(f"payload {payload[:12]} listed in the report, not stored in samples/")
        else:
            checker.check(found == payload, f"payload {payload[:12]} hashes to its name")


# ---------------------------------------------------------------- text that leaves the lab

def find_internal_references(text: str) -> list[str]:
    patterns = INTERNAL_REFERENCE_PATTERNS
    if LAYOUT.case_label == "cases":
        patterns = patterns + WORKSPACE_REFERENCE_PATTERNS
    return [f"{label}: {match.group(0)!r}" for pattern, label in patterns for match in re.finditer(pattern, text)]


# ---------------------------------------------------------------- yara

# Split a rule file into rules: name, meta dict, comment and meta text (strings excluded).
def parse_yara_rules(text: str) -> list[dict]:
    rules = []
    for match in re.finditer(r"^\s*(?:private\s+|global\s+)*rule\s+(\w+)[^{]*\{(.*?)^\}", text,
                             re.MULTILINE | re.DOTALL):
        body = match.group(2)
        meta_block = re.search(r"meta:(.*?)(?:strings:|condition:)", body, re.DOTALL)
        meta_text = meta_block.group(1) if meta_block else ""
        meta = dict(re.findall(r"(\w+)\s*=\s*\"([^\"]*)\"", meta_text))
        comments = " ".join(re.findall(r"//([^\n]*)", body))
        rules.append({"name": match.group(1), "meta": meta, "public_text": meta_text + " " + comments})
    return rules


# Prefix every rule name of a case carries: the internal name, else `sample_<short sha256>`.
def rule_prefix(sha256: str, casefile: str) -> str:
    reference = family_reference(casefile)
    return reference if INTERNAL_NAME_PATTERN.match(reference) else f"sample_{sha256[:12]}"


def check_yara(sha256: str, with_samples: bool, checker: Checker) -> None:
    casefile = read_casefile(sha256, checker)
    if casefile is None:
        return
    folder = LAYOUT.case_dir(sha256) / "yara"
    expected = f"{sha256[:12]}.yar"
    files = sorted(folder.glob("*")) if folder.is_dir() else []
    checker.check((folder / expected).is_file(), f"yara/{expected} present")
    for path in files:
        if path.name != expected:
            checker.fail(f"yara/{path.name}: not expected (one rule file per case, {expected})")
    path = folder / expected
    if not path.is_file():
        return
    text = path.read_text(encoding="utf-8")
    rules = parse_yara_rules(text)
    checker.check(bool(rules), f"{path.name}: {len(rules)} rules")
    checker.check("include " not in text, f"{path.name}: no include line")
    if with_samples:
        print(f"info  {path.name} sha256 {sha256_of_file(path)}")
    prefix = rule_prefix(sha256, casefile)
    for rule in rules:
        check_one_yara_rule(rule, path.name, prefix, with_samples, checker)


# Name, meta completeness and outside-facing text of one rule.
def check_one_yara_rule(rule: dict, file_name: str, prefix: str, with_samples: bool, checker: Checker) -> None:
    name, meta = rule["name"], rule["meta"]
    problems = []
    if not name.startswith(f"{prefix}_"):
        problems.append(f"name does not start with {prefix}_")
    missing = [key for key in ("author", "level", "sample_sha256", "confidence") if key not in meta]
    if missing:
        problems.append(f"meta lacks {', '.join(missing)}")
    problems += find_internal_references(rule["public_text"])
    if problems:
        checker.fail(f"{file_name} {name}: {'; '.join(problems)}")
    else:
        checker.ok(f"{file_name} {name} ({meta.get('level')})")
    for match in re.finditer(LEDGER_ID_PATTERN, rule["public_text"]):
        checker.warn(f"{file_name} {name}: lab ID {match.group(0)!r} in comment or meta")
    if with_samples:
        for sample in re.split(r"[,\s]+", meta.get("sample_sha256", "").strip()):
            present = SHA256_PATTERN.match(sample.lower()) and stored_sample_hash(sample.lower())
            checker.check(bool(present) and present == sample.lower(),
                          f"{name}: sample {sample[:12]} in samples/ with a matching hash")


# ---------------------------------------------------------------- stix

# Searchable values of a bundle -> is a hash of a file or certificate.
def bundle_values(objects: list[dict]) -> dict[str, bool]:
    values = {}
    for item in objects:
        found = []
        is_hash = item["type"] in ("file", "x509-certificate")
        if is_hash:
            found += list(item.get("hashes", {}).values())
            found.append(item.get("serial_number", ""))
        if item["type"] in ("domain-name", "ipv4-addr", "ipv6-addr", "url", "text"):
            found.append(item.get("value", ""))
        if item["type"] == "mutex":
            found.append(item.get("name", ""))
        if item["type"] == "windows-registry-key":
            found.append(item.get("key", ""))
        if item["type"] == "indicator":
            found += re.findall(r"=\s*'((?:[^'\\]|\\.)*)'", item.get("pattern", ""))
        for value in found:
            if value:
                values[value.lower().replace("\\\\", "\\")] = is_hash
    return values


# Every marking of a bundle is TLP:CLEAR: one definition, and no object marked otherwise.
def check_clear_marking(objects: list[dict], checker: Checker) -> None:
    definitions = [item for item in objects if item["type"] == "marking-definition"]
    clear = [item for item in definitions
             if item.get("id") in TLP_CLEAR_MARKINGS and item.get("name", "TLP:CLEAR") == "TLP:CLEAR"]
    checker.check(len(definitions) == 1 and len(clear) == 1,
                  f"{BUNDLE_NAME}: one marking-definition, TLP:CLEAR")
    allowed = {item["id"] for item in clear}
    others = [item["id"] for item in objects
              if item["type"] != "marking-definition"
              and (not item.get("object_marking_refs") or set(item["object_marking_refs"]) - allowed)]
    checker.check(not others, f"{BUNDLE_NAME}: every object marked TLP:CLEAR and nothing else"
                              + (f" ({len(others)} are not, first {others[0]})" if others else ""))


def check_stix(sha256: str, checker: Checker) -> None:
    casefile = read_casefile(sha256, checker)
    if casefile is None:
        return
    stix_dir = LAYOUT.case_dir(sha256) / "stix"
    rows = read_indicator_rows(casefile)
    checker.check(bool(rows), f"casefile.md: {len(rows)} rows in the Indicators tables")
    for path in sorted(stix_dir.glob("bundle*.json")):
        if path.name != BUNDLE_NAME:
            checker.fail(f"{path.name}: not expected (one bundle file per case, {BUNDLE_NAME})")
    path = stix_dir / BUNDLE_NAME
    if not path.is_file():
        checker.fail(f"{BUNDLE_NAME}: missing")
        return
    bundle = json.loads(path.read_text(encoding="utf-8"))
    objects = bundle.get("objects", [])
    text = json.dumps(bundle)
    checker.check('"pattern_type": "yara"' not in text and "yara/" not in text,
                  f"{BUNDLE_NAME}: no YARA object or reference")
    check_clear_marking(objects, checker)

    values = bundle_values(objects)
    for row in rows:
        if row["type"] in TYPES_KEPT_OUT_OF_STIX:
            continue
        value = row["value"].lower()
        if not (value in values or any(value in v or v in value for v in values if len(v) >= 3)):
            checker.fail(f"Indicators row not in the bundle: {row['type']} {defanged(row['value'])[:50]}")
    table_values = {row["value"].lower() for row in rows}
    for value, is_hash in values.items():
        if any(value == v or value in v for v in table_values):
            continue
        if is_hash:                                   # a lab parent's hash comes from its own case
            checker.warn(f"bundle value not an Indicators row (a lab parent's hash is one): {value[:50]}")
        else:
            checker.fail(f"bundle value not an Indicators row: {defanged(value)[:50]}")
    checker.ok(f"compared {len(rows)} Indicators rows with {len(values)} bundle values")


# ---------------------------------------------------------------- command

def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    commands = parser.add_subparsers(dest="check", required=True)
    commands.add_parser("integrity").add_argument("sha256")
    yara_command = commands.add_parser("yara")
    yara_command.add_argument("sha256")
    yara_command.add_argument("--samples", action="store_true")
    commands.add_parser("stix").add_argument("sha256")
    design_command = commands.add_parser("design")
    design_command.add_argument("file")
    design_command.add_argument("--quiet", action="store_true")


def needs_layout(arguments: argparse.Namespace) -> bool:
    return arguments.check != "design"


def run(arguments: argparse.Namespace, layout: Layout | None) -> int:
    global LAYOUT
    if arguments.check == "design":
        return report_design.run(arguments.file, arguments.quiet)
    LAYOUT = layout
    checker = Checker()
    sha256 = require_sha256(arguments.sha256)
    if arguments.check == "integrity":
        check_integrity(sha256, checker)
    elif arguments.check == "yara":
        check_yara(sha256, arguments.samples, checker)
    elif arguments.check == "stix":
        check_stix(sha256, checker)
    return checker.finish()
