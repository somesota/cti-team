# Identifiers, confidence and second runs

## Confidence

| In the report | `confidence` |
|---|---|
| `high` | 85 |
| `medium` | 50 |
| `low` | 15 |

Never above the report. An item with no stated confidence is a gap listed in the trace, not an
object.

## Identifiers

Every identifier is computed, so that a second run gives the same objects:

- **Observables**: UUIDv5 over the properties the specification names, in the namespace
  `00abedb4-aa42-466c-9c01-fed23315a9b7`.
- **Other objects and links**: UUIDv5 over `<type>|<natural key>`, in one namespace of the lab,
  the same for every case: the UUIDv5 of the author identity's id under the namespace above. It
  is a constant at the top of `build_bundle.py` and a line of the trace.
- **Natural keys**: the sample's SHA256 for its `report` and its `file`; the family name for the
  `malware` when the user named the family, so that two cases of one family give the same
  object, and the sample's SHA256 under a temporary name; the pattern for an indicator; the type
  and both ends for a link.
- **A hop of the chain** is shared by two cases, so it does not depend on the lab's namespace:
  `relationship--` and the UUIDv5, in the observables' namespace, of
  `relationship|<type>|<source SHA-256>|<target SHA-256>` in lowercase. Its `created` is fixed,
  and its description is the same from both sides: "The file drops the next stage." or "The file
  downloads the next stage.".
- An identifier taken from the knowledge base is never altered, and the trace lists it.

## Second runs

- `spec_version` is `"2.1"`; `created` and `modified` are in UTC with milliseconds.
- A second run keeps the `created` of each object from the earlier bundle and changes `modified`
  only where the content changed.
- `build_bundle.py` writes `bundle.json` with sorted keys and an indent of two spaces. The URL
  of a published report and the looked-up identifiers are constants of the script, so that a
  run with the same report gives the same bytes.
- An import never deletes: an object removed from a bundle is deleted in the knowledge base by
  the user.
