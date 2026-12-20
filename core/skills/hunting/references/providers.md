# The services behind `cti-team hunt`

```bash
cti-team hunt --list
cti-team hunt <provider> --help                       # the options, as the command knows them
cti-team hunt urlhaus --ip 203.0.113.7 --output cases/<sha256>/hunts/<folder>/raw/
```

The command reads the API keys itself. A provider with no key answers with an error saying so:
that is a line of coverage, and the hunt goes on with the others. An import error (`requests`,
`dotenv`) means the hunting extras are not installed (`uv tool install 'cti-team[hunt]'`), which
is for the user to do.

Every provider takes `--output <folder>` for its raw JSON. The defaults differ from one provider
to the other (`/tmp`, `data/`), so always give it.

A query is seen by the service, and on some of them by its other users: looking up a value says
that someone is interested in it.

## What each one knows

| Provider | Knows | Main options | Limits |
|---|---|---|---|
| `threatfox` | Indicators published with a family and a threat type (`botnet_cc`, `payload_delivery`) | `--ioc` (`--exact` for no wildcard), `--hash`, `--malware`, `--tag`, `--label`, `--recent <days>` | One abuse.ch key serves ThreatFox, URLhaus and MalwareBazaar |
| `urlhaus` | URLs serving malware, their payloads, their status (`online`, `offline`) | `--url`, `--ip`, `--domain`, `--hash`, `--tag`, `--signature` | `--ip` and `--domain` return at most 100 URLs, even when `url_count` is larger |
| `malwarebazaar` | Samples with family, tags, similarity hashes, signing certificate | `--hash`, `--signature`, `--tag`, `--imphash`, `--tlsh`, `--telfhash`, `--gimphash`, `--dhash-icon`, `--yara`, `--clamav`, `--issuer-cn`, `--subject-cn`, `--serial-number`, `--limit` | Broad tags (`exe`, `elf`) time out: use a family, a hash or a certificate. `--download` fetches a live sample: that is an acquisition, decided by the user |
| `virustotal` | Detections, and the relationships between files, URLs, domains and addresses | `--hash`, `--ip`, `--domain`, `--url`, `--relationship <type> <id> <name>`, `--limit` | Public API: 4 requests a minute (the command waits), 500 a day. See [virustotal.md](virustotal.md) |
| `shodan` | Open ports, banners, host names of an address | `--internetdb <ip>` (no key), `--resolve`, `--count`, and with a paid plan `--ip`, `--domain`, `--reverse`, `--search` | A free key answers "Access denied" to the paid ones |
| `censys` | Hosts and the certificates they serve | `--ip`, `--certificate <sha256>`, `--web-property <host:port>`, `--fields` | `--at-time` answers 403 on a free plan |
| `crtsh` | Every name that appeared in a certificate for a domain, with dates and issuers | `--domain`, `--exact`, `--include-expired` | No key. Slow, 502 or 503 under load (three retries). A name proves that a certificate was issued, not that the host exists |
| `joesandbox` | Public sandbox analyses: verdict, signatures, network indicators | `--search <hash, name, URL>`, `--info <webid>`, `--summary <webid>` | Read-only: the command submits nothing. `--download` fetches reports and artifacts, into `<output>/<webid>/` |

## Local databases

`threatfox`, `urlhaus` and `malwarebazaar` can search a full export kept on disk (`--search`),
which costs no API call and tells the service nothing.

| Step | `threatfox`, `malwarebazaar` | `urlhaus` |
|---|---|---|
| Is there a copy, and how old | `--database-info` | No option: `--search` says which copy it uses |
| Search it | `--search <term>` | `--search <term>` |
| Download or refresh it | `--download-database` | Done by `--search` when the copy is missing or old |

The copies are kept in `--data-dir` (default `data`). An export can be downloaded 4 times a day;
an HTTP 429 means the quota is spent until 00:00 UTC, and the API lookups remain.

## Running several lookups

Independent lookups on different services can run side by side. VirusTotal runs one at a time,
and two calls to the same quota-limited service never run together.

An error, a rate limit or a denial is written down with the lookup that caused it: the reader
must be able to tell "asked, nothing known" from "could not ask".
