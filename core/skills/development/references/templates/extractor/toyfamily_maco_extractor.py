#!/usr/bin/env python3
"""MACO wrapper of the ToyFamily extractor (TEMPLATE). Static only.

Thin adapter: the extraction is in ``toyfamily_extractor.py`` beside this file, which also runs alone. This file maps
its result to the MACO model: the configuration to the model fields, each payload to a binary of the model. A service
that reads ``binaries`` gets each payload as a child of the input, with ``other.parent_tags`` for the input and
``other.child_tags`` for the children.
"""

from typing import Any, BinaryIO

try:  # only this wrapper needs maco
    from maco.extractor import Extractor
    from maco.model import ExtractorModel
except ImportError:
    Extractor = object
    ExtractorModel = None

from .toyfamily_extractor import FAMILY
from .toyfamily_extractor import MAX_INPUT_BYTES
from .toyfamily_extractor import extract_with_payloads

AUTHOR = "somesota"
LAST_MODIFIED = "2026-12-19"  # required by MACO (YYYY-MM-DD)
PARENT_TAGS = ["packer:toyfamily"]  # for the input, when a payload is given
CHILD_TAGS = ["unpacker:toyfamily"]  # for each payload
# Mandatory: a service runs the class only on the files its rule matches. yara-x syntax, not a `global` rule.
YARA_RULE = r"""
rule toyfamily
{
    meta:
        description = "Marker line of the ToyFamily configuration"
    strings:
        $marker = "TOYCFG1\n"
    condition:
        $marker
}
"""


class ToyFamily(Extractor):
    """ToyFamily (template): version and C2 of the toy configuration; the payloads as binaries."""

    family = FAMILY
    author = AUTHOR
    last_modified = LAST_MODIFIED
    sharing = "TLP:CLEAR"
    yara_rule = YARA_RULE

    def run(self, stream: BinaryIO, matches: list) -> Any:
        config, payloads = extract_with_payloads(stream.read(MAX_INPUT_BYTES + 1))
        if config is None:
            return None
        model = ExtractorModel.model_validate(config)
        if payloads:
            model.other["parent_tags"] = PARENT_TAGS
            model.other["child_tags"] = CHILD_TAGS
            model.binaries = [ExtractorModel.Binary(datatype="payload", data=payload) for payload in payloads]
        return model
