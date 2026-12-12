#!/usr/bin/env python3
"""MACO wrapper for the config extractor (TEMPLATE). Static only (Rule 0).

Thin adapter: the lab's ``karton-config-extractor`` loads the MACO class below through configextractor-py, and
the folder's own ``maco`` runs it (``cti-team sandbox run --tool maco <folder>``). All the logic and the standalone command line live in the sibling module ``extractor_core.py``
(``cti-team sandbox run <folder>/extractor_core.py <file>``); this file only maps the core's ``extract()`` to the model.

Two files, one parser id ``somesota.<family>.extractor.<Class>``:
- ``extractor_core.py``: the extractor you read and run (``extract(data) -> dict | None`` plus its command line), no maco;
- ``extractor.py`` (this file): the MACO class, importing the core as a sibling.

To make a new extractor, change the class attributes below (``family`` comes from the core, plus ``yara_rule``) and the
PER-FAMILY block in ``extractor_core.py``. Rules: README.md in this folder.
"""

from typing import Any, BinaryIO

try:  # the MACO library view (karton-config-extractor, the folder's own maco); only this wrapper needs it (guarded import)
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:  # imported for the class base when maco is absent (the core and its CLI need none of it)
    Extractor = object
    ExtractorModel = None

from .extractor_core import FAMILY, MAX_INPUT_BYTES, extract  # the core beside this file (relative import, see README)

AUTHOR = "somesota"
LAST_MODIFIED = "2026-11-26"  # required by MACO (YYYY-MM-DD)
# Mandatory in the lab: the service runs the class only on files that match it. yara-x syntax, never a "global" rule.
YARA_RULE = """
rule template_toycfg
{
    strings:
        $marker = "TOYCFG1"
    condition:
        $marker
}
"""


class ToyConfigExtractor(Extractor):  # MACO class: one per file, base written exactly "(Extractor)", colon right after
    """TOYCFG1 toy config extractor (template). The docstring is the description the library shows."""

    family = FAMILY
    author = AUTHOR
    last_modified = LAST_MODIFIED
    sharing = "TLP:CLEAR"
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        config = extract(stream.read(MAX_INPUT_BYTES + 1))
        return None if config is None else ExtractorModel.model_validate(config)
