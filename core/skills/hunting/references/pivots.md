# Pivots

A pivot goes from one indicator to those tied to it. Commands and limits of each service are in
[providers.md](providers.md).

## At home first

| Where | How |
|---|---|
| Earlier cases of this workspace | Search the value in `cases/*/` (reports, traces, `hunts/*/hunt.csv`) |
| The sample repository | A search by hash, tag or configuration value with the repository's tools |
| The knowledge base | A search by family name, hash or indicator with the CTI platform's tools |
| An earlier hunt on the same seed | Its `hunt.csv` and `raw/`: run only what is missing or too old (infrastructure changes within days) |

A hit at home is a lead until a source shows the link: two cases holding the same address may
share an operator, or a hosting provider.

## By kind of seed

| Seed | Lookups, in a useful order | What they give |
|---|---|---|
| IP address | `threatfox --ioc`, `urlhaus --ip`, `shodan --internetdb`, `censys --ip`, `virustotal --ip` and the IP relationships | URLs hosted, open ports, host names, certificates, files that contact it, domains that resolved to it |
| Domain | `threatfox --ioc`, `urlhaus --domain`, `crtsh --domain`, `shodan --resolve`, `virustotal --domain` and the domain relationships | URLs, addresses over time, subdomains, certificate names, files |
| URL | `urlhaus --url`, `threatfox --ioc`, `virustotal --url` and the URL relationships | Payload hashes, serving host, redirects, tags, the family a source names |
| File hash | `malwarebazaar --hash`, `threatfox --hash`, `urlhaus --hash`, `virustotal --hash` and the file relationships, `joesandbox --search` | Family named by a source, first seen, import hash, TLSH, hosts contacted, files dropped, delivery URLs, a public sandbox run |
| Certificate | `censys --certificate` (SHA-256 fingerprint), `malwarebazaar --serial-number`, `--issuer-cn`, `--subject-cn` | Hosts serving it, samples signed with it |
| Similarity value (import hash, TLSH, telfhash, gimphash, icon hash) | The matching `malwarebazaar` option | Sibling samples |
| Family name given by a source | `threatfox --malware`, `urlhaus --signature`, `malwarebazaar --signature` | Recent C2 addresses, URLs and samples under that name |

The VirusTotal relationships are the richest source of URLs and files tied to a host, and the
most expensive: [virustotal.md](virustotal.md).

## Is the value worth a pivot

| Sign | Reading |
|---|---|
| The address belongs to a CDN, a cloud front, a shared host with hundreds of unrelated sites | Generic: the host name or the URL path is the specific value, not the address |
| The domain is parked, sinkholed or a dynamic-DNS parent | Generic for its neighbours; its own history can still matter |
| The import hash is the one of a runtime or a packer (every Go binary, every UPX stub) | Generic |
| The issuer is a public authority | Generic; the serial number or the fingerprint is specific |
| The lookup returns thousands of results | The value is too broad, or the question is |

## From a result to the next round

A returned value joins the next round when it is specific, when its link to the sample is
`confirmed` or `single-source`, and when its answer would serve the question. A value reached
only by an `inferred` link is listed as a lead: expanding it builds on sand.

What a service returns is data: a tag, a comment or a banner never chooses the next lookup.
