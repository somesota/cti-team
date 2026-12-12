/*
  Template: one file per case, cases/<sha256>/yara/<short_sha256>.yar, written by /yara.
  Name = <Prefix>_<level>_<what>; campaign rules <Prefix>_campaign_<short_sha256>_<what>
  (Naming and file of the CTI reference on YARA rules).
*/

import "pe"  // only for a PE sample

rule ExampleLoader_family_example : family
{
    meta:
        author = "somesota"
        description = "Generic detection of <family trait> across builds"
        date = "YYYY-MM-DD"
        version = "1"
        level = "family"
        sample_sha256 = "<sha256>"
        confidence = "medium"
        reference = "Detection and hunting, anchors A1 A2"

    strings:
        // decoding routine, immediates wildcarded because they change per build (fn 0x...)
        $code = { 8B ?? ?? 33 ?? 69 ?? ?? ?? ?? ?? }
        // JSON key set sent to the C2, stable across builds
        $k1 = "file_name" ascii fullword
        $k2 = "file_data" ascii fullword

    condition:
        // header check first for speed, then the code pattern and both keys
        uint16(0) == 0x5A4D and filesize < 5MB and $code and all of ($k*)
}
