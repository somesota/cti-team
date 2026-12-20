# Third-party tools and credits

cti-team is glue and method: it describes how an AI assistant uses tools that other people wrote.
**None of the tools below belongs to cti-team or to Somesota.** Names and trademarks are their
owners'; "tested with" means we ran it, not that its authors endorse this project.

Licences checked on 2026-12-06 against each upstream repository. Check again before you
redistribute anything: a licence can change between versions.

## 1. Code shipped in this repository

Only one third-party code base is copied here.

| Component | Owner | Licence | Where | Version | Changes |
|---|---|---|---|---|---|
| [xtm-mcp](https://github.com/FiligranHQ/xtm-mcp) (OpenCTI MCP server) | Filigran SAS | Apache-2.0 | `integrations/opencti/mcp-server/` | commit `456c188` (2026-06-07) | none; some upstream files left out, see `VENDORED.md` there |

Its `LICENSE` is kept beside the code, and `NOTICE` at the root names it.

## 2. Tools the lab connects to, not shipped here

You install and run these yourself. cti-team holds only a description of how to reach each one
(`integrations/<name>/profile.toml`, and `usage.md` or a skill page), which contains the names of their tools and none
of their code.

| Tool | Owner | Licence | Used as | Tested with |
|---|---|---|---|---|
| [RePythonNET-MCP](https://github.com/SEKOIA-IO/RePythonNET-MCP) | **SEKOIA.IO** | MIT | .NET static analysis (slot `dotnet`) | commit `1056cfd` |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | National Security Agency | Apache-2.0 | native static analysis (slot `native`) | 12.2 |
| [GhidrAssistMCP](https://github.com/symgraph/GhidrAssistMCP) | symgraph (Jason Tang) | MIT | MCP bridge of Ghidra, headless | 3.1.0 |
| [MWDB Core](https://github.com/CERT-Polska/mwdb-core) | CERT Polska | AGPL-3.0-or-later with an exception, see its `LICENSE` | sample repository (slot `repository`), over its HTTP API | |
| [Karton](https://github.com/CERT-Polska/karton) | CERT Polska | BSD-3-Clause | optional triage pipeline behind MWDB | |
| [OpenCTI](https://github.com/OpenCTI-Platform/opencti) | Filigran SAS | Apache-2.0 (Community Edition); its Enterprise Edition has its own licence | CTI platform (slot `cti`), read-only | |
| [Maco](https://github.com/CybercentreCanada/Maco) | Canadian Centre for Cyber Security | MIT | model the extractor and unpacker templates are written for (imported, not copied) | |
| YARA, 7-Zip | their authors | BSD-3-Clause; LGPL with restrictions | command-line programs the roles call | |

The MWDB MCP server in `integrations/mwdb/mcp-server/` is cti-team's own code (MIT). It
talks to MWDB over HTTP and contains no MWDB code.

### RePythonNET-MCP: what is ours and what is not

RePythonNET-MCP is written and owned by SEKOIA.IO (MIT, Copyright (c) 2026 SEKOIA.IO). In this
repository, `integrations/repythonnet/` holds only:

- `profile.toml`: how the lab reaches the server (how it is used is in the `reverse-engineering` skill);
- `container/`: our recipe to run their server in a hardened container, built from **your own
  checkout** of their repository. The image is tagged `local/repythonnet-mcp` on purpose.

If you publish an image built from that recipe you redistribute their server and the libraries in
its `dll/` folder, and take on their licences: the MIT notice of RePythonNET-MCP, dnlib and the
ILSpy libraries (MIT), and the dnSpy libraries (`dnSpy.*.dll`; dnSpy is GPL-3.0, which is a
stronger obligation than MIT). Mono comes from the Debian package. This project publishes no such
image.

### Ghidra headless image: what is ours and what is not

`integrations/ghidra-headless/container/` holds only our recipe (Dockerfile, entrypoint, compose
file). `cti-team ghidra build` downloads the official Ghidra and GhidrAssistMCP release archives on your
machine (or takes your own folders) and builds the image on a Java base image (Eclipse Temurin). The image is tagged
`local/ghidra-headless-mcp` on purpose: publishing it would redistribute Ghidra (Apache-2.0, with
the third-party components listed in its own `LICENSE` and `GPL/` folders), GhidrAssistMCP (MIT)
and the JDK, under their licences. This project publishes no such image.

## 3. Services queried by `cti-team hunt`

cti-team ships its own small clients. The data and the API terms belong to each provider, and
their terms bind you, the user of your key (rate limits, no commercial use on free plans, rules on
sharing results).

| Provider | Owner |
|---|---|
| VirusTotal | Google / Chronicle |
| ThreatFox, URLhaus, MalwareBazaar | abuse.ch |
| Shodan | Shodan |
| Censys | Censys |
| Joe Sandbox | Joe Security |
| crt.sh | Sectigo |

## 4. Python packages

Installed from PyPI when you install, never copied here. The lists are `pyproject.toml`
(`requests`, `python-dotenv` for hunting), `integrations/mwdb/mcp-server/pyproject.toml` (`mcp`,
`httpx`), `integrations/opencti/mcp-server/requirements.txt` and
`core/templates/sandbox-env/requirements*.txt`. Each keeps its own licence.

## 5. Formats and frameworks referenced

STIX 2.1 (OASIS), MITRE ATT&CK (The MITRE Corporation), the Diamond Model, TLP (FIRST), Sigma.

## Adding or updating an entry

- A new integration: add its row in section 2 with owner, licence and link before it is merged.
- Copying third-party code: keep its licence file beside it, add a `VENDORED.md` (upstream, commit,
  licence, changes), a row in section 1 and a line in `NOTICE`.
- Never rename someone else's tool after this project or your organisation: not in a folder, an
  image, a container or a compose project name.
