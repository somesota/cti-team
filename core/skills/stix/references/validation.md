# Validating the bundle

`validate_bundle.py` checks the file the generator wrote. It uses the standard library for the
checks below, then `stix2.parse(..., allow_custom=True)` on the whole file. It prints a count per
object type and every error. Every error is fixed in the generator, never in the bundle.

| Check | What must hold |
|---|---|
| Shape | The JSON parses; the top level is a `bundle` with `objects`; no object twice |
| Common fields | Every object has `type`, `spec_version` `2.1` and a valid `id`; every object but the identity and the marking has `created`, `modified`, `created_by_ref`, `object_marking_refs` |
| References | Every `*_ref` and `*_refs` points to an object of the file, or to an identifier taken from the knowledge base and listed as such |
| Links | Each type is valid for its two ends; `related-to` only where no typed link exists, with the observable as source; no `malware -> file`, no `malware -> malware`; every object and link is in the report's `object_refs` |
| Patterns | Well formed, `pattern_type` `stix` only; hash lengths of 64, 40 and 32 hexadecimal characters |
| Tables to bundle | Every row of the Indicators tables is an observable, with an indicator when it detects, with its value and its confidence. The rows kept out are printed |
| Bundle to tables | Every value of the bundle is a row of the tables, apart from the hashes of a parent, which come from the parent's report. No value known only from the Hunting indicators table. The generator holds no indicator value itself |
| Raw values | No defanged text inside the bundle |
| Reader's text | Every `name`, `description` and external reference is scanned for what [text.md](text.md) forbids. Every hit is an error. No `note` object |
| Report object | Description under 3,000 characters, no table, no fenced block, the Summary present. With a URL: it ends the description and is the first reference |
| Malware object | `is_family` and `aliases` as the mapping says; four sentences at most; every citation key is a `source_name` of the same object |
| Diamond | Every Infrastructure and Victim row at `medium` or higher is mapped, or printed with the reason |
| Chain | Exactly one `malware`; every marked Related files row is a `file` linked from the sample file; the hops of an analysed parent are present; each hop has the shared identifier; the sample file has exactly one `related-to` to the malware, and no other file has one |
| Marking | One bundle file; exactly one `marking-definition`, the standard `TLP:CLEAR`; every other object carries it; no `labels` on any object; one `report` |

The validator's output goes in the trace as it is.

Whether a published report's URL answers is checked by a role that has web access, and noted in
the trace. The scripts run in the sandbox, which has no network.
