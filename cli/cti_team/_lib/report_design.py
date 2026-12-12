# Readability and layout checker for the lab's reports (`cti-team check design`).
#
# Measures the rules of the report design guide on a case casefile.md.
# Standard library only, read-only, treats the file as data.
#
# Exit code 1 when at least one `error` finding exists, else 0.

from __future__ import annotations

import re
from dataclasses import dataclass
from itertools import pairwise

GUIDE = [
    "Summary",
    "Overview",
    "Reverse guide",
    "Recipes",
    "C2 communication",
    "Indicators of compromise",
]
REFERENCE = [
    "MITRE ATT&CK",
    "Diamond model",
    "Detection and hunting",
    "Attribution and context",
    "Derived artifacts and next investigations",
    "Basic properties",
    "Sample claims and gaps",
]
APPENDICES = [
    "Appendix: Related analyses",
    "Appendix: YARA anchors",
    "Appendix: Recipe edge cases",
    "Appendix: External observations",
]
OLD_NAMES = {
    "Key highlights": "Summary",
    "At a glance": "Summary",
    "Family overview": "Summary",
    "Execution overview": "Overview",
    "Control flow": "Reverse guide",
    "Capabilities at first glance": "MITRE ATT&CK",
}
# section names a pointer may cite: "(Appendix: Recipe edge cases)", "(row 8.4, Derived artifacts)"
POINTER_NAMES = REFERENCE + APPENDICES + ["Observed exchange",
                                           "Appendix A", "Appendix B", "Appendix C", "Appendix D"]

LOG_WORDS = [
    r"\baddendum\b", r"\biteration\b", r"\bturn \d", r"\bsuperseded\b", r"\bpost-loop\b",
    r"\bearlier assessment\b", r"\bkept as the record\b",
    r"\[(RE|DEV|HUNT|DATA|YARA|STIX|PUB|WRITER|CTI)\]",
]
ADDR_RE = re.compile(r"\b0x[0-9A-Fa-f]{4,}\b")
BYTES_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2} ){3,}[0-9A-Fa-f]{2}\b")

MAX_COLS = 6
CELL_WARN = 160
CELL_ERR = 300
LINE_ERR = 400
PARA_WORDS_WARN = 90
SENT_WORDS_WARN = 35
SUMMARY_WORDS_WARN = 220
DIAMOND_VERTICES = ["Adversary", "Infrastructure", "Victim", "Capability"]
MAX_ALERTS = 2


@dataclass
class Finding:
    level: str
    line: int
    msg: str


@dataclass
class Section:
    name: str
    level: int
    start: int
    end: int = 0


def words(s: str) -> int:
    return len(s.split())


def strip_inline_code(s: str) -> str:
    return re.sub(r"`[^`]*`", "`x`", s)


class Checker:
    def __init__(self, path: str):
        self.path = path
        self.findings: list[Finding] = []
        with open(path, encoding="utf-8") as f:
            self.raw = f.read().splitlines()
        self.sizes: list[tuple[str, int]] = []
        self.classify()
        self.secs = self.sections()
        self.body_start = next((s.start for s in self.secs if s.level == 2), 0)

    def add(self, level: str, line: int, msg: str):
        self.findings.append(Finding(level, line, msg))

    # ---- parsing -------------------------------------------------------
    # Tag every line: code | mermaid | fence | comment | table | heading | alert | html | prose | blank.
    def classify(self):
        tags = []
        in_fence = None
        in_comment = False
        for raw_line in self.raw:
            s = raw_line.strip()
            if in_comment:
                tags.append("comment")
                if "-->" in s:
                    in_comment = False
                continue
            if s.startswith("<!--"):
                tags.append("comment")
                if "-->" not in s:
                    in_comment = True
                continue
            if in_fence:
                if s.startswith("```"):
                    tags.append("fence")
                    in_fence = None
                else:
                    tags.append(in_fence)
                continue
            if s.startswith("```"):
                in_fence = "mermaid" if "mermaid" in s else "code"
                tags.append("fence")
                continue
            if s.startswith("#"):
                tags.append("heading")
            elif s.startswith("|"):
                tags.append("table")
            elif s.startswith(">"):
                tags.append("alert")
            elif s.startswith(("<details", "</details", "<summary")):
                tags.append("html")
            elif s == "":
                tags.append("blank")
            else:
                tags.append("prose")
        self.tags = tags

    def sections(self) -> list[Section]:
        secs: list[Section] = []
        for i, raw_line in enumerate(self.raw):
            if self.tags[i] != "heading":
                continue
            m = re.match(r"^(#+)\s+(.*)$", raw_line)
            secs.append(Section(m.group(2).strip(), len(m.group(1)), i))
        for a, b in pairwise(secs):
            a.end = b.start
        if secs:
            secs[-1].end = len(self.raw)
        return secs

    def body(self, name: str) -> list[int]:
        return [i for s in self.secs if s.name == name for i in range(s.start, s.end)]

    # ---- structure -------------------------------------------------------
    def check_structure(self):
        secs = self.secs
        names_top = [s.name for s in secs if s.level == 2]
        for s in secs:
            if s.name in OLD_NAMES:
                self.add("error", s.start + 1,
                         f"old section name '{s.name}': the design guide folds it into '{OLD_NAMES[s.name]}'")
            if s.level > 3:
                self.add("error", s.start + 1, f"heading deeper than allowed: '{s.name}'")
        for n in GUIDE + REFERENCE:
            if n not in names_top:
                self.add("error", 1, f"missing section '{n}'")
        self.check_order(names_top, GUIDE + REFERENCE + APPENDICES)
        for n in names_top:
            if n.startswith("Appendix") and n not in APPENDICES:
                self.add("warn", 1, f"appendix name outside the design guide: '{n}'")
        mitre = [s for s in secs if s.name == "MITRE ATT&CK"]
        before_mitre = self.raw[max(0, mitre[0].start - 6):mitre[0].start] if mitre else []
        if mitre and not any(raw_line.strip() == "---" for raw_line in before_mitre):
            self.add("warn", mitre[0].start + 1, "no horizontal rule and caption before the reference part")
        known = set(GUIDE + REFERENCE + APPENDICES)
        for n in names_top:
            if n not in known and not n.startswith("Appendix"):
                self.add("warn", 1, f"section name outside the design guide: '{n}'")
        alerts = sum(1 for i, t in enumerate(self.tags) if t == "alert" and re.match(r"^>\s*\[!", self.raw[i]))
        if alerts > MAX_ALERTS:
            self.add("warn", 1, f"{alerts} alerts (limit {MAX_ALERTS})")
        for s in secs:
            if s.level >= 2:
                self.sizes.append(("  " * (s.level - 2) + s.name, s.end - s.start))

    def check_order(self, names: list[str], expected: list[str]):
        order = [n for n in names if n in expected]
        present = [n for n in expected if n in names]
        if order != present:
            self.add("error", 1, f"section order differs from the design guide: {order}")

    def check_summary(self):
        lines = self.body("Summary")
        if not lines:
            return
        prose = [i for i in lines if self.tags[i] == "prose"]
        text = " ".join(self.raw[i] for i in prose)
        paras, prev_blank = 0, True
        for i in lines:
            if self.tags[i] == "prose" and prev_blank:
                paras += 1
            prev_blank = self.tags[i] != "prose"
        if paras and not 2 <= paras <= 5:
            self.add("warn", lines[0] + 1, f"Summary has {paras} paragraphs (3 or 4 expected)")
        if words(text) > SUMMARY_WORDS_WARN:
            self.add("warn", lines[0] + 1, f"Summary has {words(text)} words (limit {SUMMARY_WORDS_WARN})")
        for i in prose:
            if ADDR_RE.search(self.raw[i]):
                self.add("error", i + 1, "address in the Summary")
            if BYTES_RE.search(self.raw[i]):
                self.add("error", i + 1, "byte string in the Summary")
        if any(self.tags[i] in ("table", "mermaid") for i in lines):
            self.add("warn", lines[0] + 1, "table or diagram inside the Summary")

    def check_diamond(self):
        lines = self.body("Diamond model")
        if not lines:
            return
        text = "\n".join(self.raw[i] for i in lines)
        for v in DIAMOND_VERTICES:
            if not re.search(rf"^\*\*{v}\*\*", text, re.MULTILINE):
                self.add("warn", lines[0] + 1, f"Diamond model: no '**{v}**' vertex")

    def check_overview(self):
        lines = self.body("Overview")
        if lines:
            if not any("flowchart" in self.raw[i] for i in lines if self.tags[i] in ("mermaid", "fence")) \
               and not any("flowchart" in self.raw[i] for i in lines):
                self.add("error", lines[0] + 1, "Overview has no Mermaid flowchart")
            steps = [i for i in lines if self.tags[i] == "prose" and re.match(r"^\*\*\d", self.raw[i])]
            if len(steps) < 3:
                self.add("error", lines[0] + 1, f"Overview has {len(steps)} numbered step lines (3 or more expected)")
            nodes = set()
            for i in lines:
                if self.tags[i] == "mermaid":
                    nodes.update(re.findall(r"\b([A-Za-z]\w*)\s*[\[\(\{]", self.raw[i]))
            if nodes and not 6 <= len(nodes) <= 12:
                self.add("warn", lines[0] + 1, f"overview flowchart has {len(nodes)} nodes (6 to 12 expected)")
            for i in lines:
                if self.tags[i] in ("prose", "mermaid") and ADDR_RE.search(self.raw[i]):
                    self.add("error", i + 1, "address in the Overview")
        lines = self.body("Reverse guide")
        if lines and not any("sequenceDiagram" in self.raw[i] for i in lines):
            self.add("error", lines[0] + 1, "Reverse guide has no Mermaid sequenceDiagram")

    def check_pointers(self):
        headings = " ".join(s.name for s in self.secs)
        for i, raw_line in enumerate(self.raw):
            if self.tags[i] not in ("prose", "table", "alert"):
                continue
            for n in POINTER_NAMES:
                if n in raw_line and n not in headings:
                    self.add("warn", i + 1, f"pointer to an absent section: '{n}'")
                    break

    # ---- tables and prose ----------------------------------------------
    def check_tables(self):
        indicators = set(self.body("Indicators of compromise")) | set(self.body("Detection and hunting"))
        for i, raw_line in enumerate(self.raw):
            if self.tags[i] != "table":
                continue
            cells = [c.strip() for c in raw_line.strip().strip("|").split("|")]
            if i and self.tags[i - 1] != "table":
                cols = len(cells)
                if cols > MAX_COLS + (2 if i in indicators else 0):
                    self.add("error", i + 1, f"table with {cols} columns (limit {MAX_COLS})")
                if all(c == "" for c in cells):
                    self.add("warn", i + 1, "empty header row: use 'Field | Value'")
            if set(raw_line.replace("|", "").replace("-", "").replace(":", "").strip()) == set():
                continue
            for c in cells:
                if " " not in c:
                    continue  # a bare hash, URL or pattern is as long as it is
                if len(c) > CELL_ERR:
                    self.add("error", i + 1, f"table cell of {len(c)} chars (limit {CELL_WARN}): {c[:50]}...")
                elif len(c) > CELL_WARN:
                    self.add("warn", i + 1, f"table cell of {len(c)} chars (limit {CELL_WARN}): {c[:50]}...")
            if "—" in raw_line:
                self.add("error", i + 1, "em-dash in a table")
            if i >= self.body_start:
                for pat in LOG_WORDS:
                    if re.search(pat, strip_inline_code(raw_line), flags=re.IGNORECASE):
                        self.add("error", i + 1, f"log language in a table: /{pat}/")

    def check_prose(self):
        para: list[tuple[int, str]] = []

        def flush():
            if not para:
                return
            first, text = para[0][0], " ".join(t for _, t in para)
            if re.match(r"^\s*([-*]|\d+\.|\*\*)", para[0][1]):
                para.clear()
                return
            if words(text) > PARA_WORDS_WARN:
                self.add("warn", first + 1, f"paragraph of {words(text)} words (limit {PARA_WORDS_WARN})")
            addrs = set(ADDR_RE.findall(strip_inline_code(text)))
            if len(addrs) >= 3:
                self.add("warn", first + 1, f"paragraph with {len(addrs)} addresses: table candidate")
            for sent in re.split(r"(?<=[.!?])\s+", text):
                if words(sent) > SENT_WORDS_WARN:
                    self.add("warn", first + 1,
                             f"sentence of {words(sent)} words (limit {SENT_WORDS_WARN}): {sent[:60]}...")
            para.clear()

        for i, raw_line in enumerate(self.raw):
            t = self.tags[i]
            if t == "prose":
                if re.match(r"^\s*([-*]|\d+\.|\*\*\d[-\d.]*\*\*)\s", raw_line):
                    flush()
                para.append((i, raw_line))
                if len(raw_line) > LINE_ERR:
                    self.add("error", i + 1, f"prose line of {len(raw_line)} chars (limit {LINE_ERR})")
                sl = strip_inline_code(raw_line)
                if "—" in sl:
                    self.add("error", i + 1, "em-dash in prose")
                if re.search(r"(?<![-<])->|=>", sl):
                    self.add("error", i + 1, "arrow in prose")
                if i >= self.body_start:
                    for pat in LOG_WORDS:
                        if re.search(pat, sl, flags=re.IGNORECASE):
                            self.add("error", i + 1, f"log language: /{pat}/")
            elif t == "alert":
                if "—" in strip_inline_code(raw_line):
                    self.add("error", i + 1, "em-dash in an alert")
            else:
                flush()
        flush()

    def check_mermaid(self):
        for i, raw_line in enumerate(self.raw):
            if self.tags[i] == "mermaid":
                if ";" in raw_line:
                    self.add("error", i + 1, "semicolon inside a Mermaid diagram")
                if re.search(r"^\s*[A-Za-z]\w*\[[^\]]*[()\"][^\]]*\]", raw_line):
                    self.add("error", i + 1, "parenthesis or quote inside a flowchart node label")

    # ---- run -------------------------------------------------------------
    def run(self) -> int:
        self.check_structure()
        self.check_summary()
        self.check_diamond()
        self.check_overview()
        self.check_pointers()
        self.check_tables()
        self.check_prose()
        self.check_mermaid()
        return 1 if any(f.level == "error" for f in self.findings) else 0


def run(path: str, quiet: bool) -> int:
    c = Checker(path)
    rc = c.run()
    c.findings.sort(key=lambda f: (0 if f.level == "error" else 1, f.line))
    errors = sum(1 for f in c.findings if f.level == "error")
    print(f"{c.path}: {len(c.raw)} lines, {errors} errors, {len(c.findings) - errors} warnings")
    if not quiet:
        for f in c.findings:
            print(f"  {f.level:5} L{f.line:<5} {f.msg}")
        print("sections (lines):")
        for name, n in c.sizes:
            print(f"  {n:5}  {name}")
    return rc
