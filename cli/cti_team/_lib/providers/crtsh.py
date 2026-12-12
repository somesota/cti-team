#!/usr/bin/env python3
"""Certificate transparency lookup on crt.sh: every name that appeared in a certificate for a domain.

    cti-team hunt crtsh --domain example.com [--exact] [--include-expired] [--output DIR]

Passive: the request goes to crt.sh, never to the domain or its name servers. No API key.
Prints JSON: the distinct names (wildcards kept, marked), and for each name the first and last
certificate dates and its issuers. `--output DIR` also saves the raw crt.sh answer.

Limits: crt.sh is a free public service; it is slow and answers 502 or 503 under load (the command
retries three times, then stops). A large zone can take a minute. Names in certificates are claims of
whoever requested the certificate: a name here proves a certificate was issued, not that the host exists.
"""

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

CRTSH_URL = "https://crt.sh/"
REQUEST_TIMEOUT_SECONDS = 90
RETRY_WAITS_SECONDS = (5, 15, 30)
DOMAIN_PATTERN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")


# The crt.sh rows for the domain (and its subdomains unless exact).
def fetch(domain: str, exact: bool, include_expired: bool) -> list:
    query = {"q": domain if exact else f"%.{domain}", "output": "json"}
    if not include_expired:
        query["exclude"] = "expired"
    url = CRTSH_URL + "?" + urllib.parse.urlencode(query)
    request = urllib.request.Request(url, headers={"User-Agent": "crtsh-lookup/1.0", "Accept": "application/json"})
    last_error = None
    for wait in (0, *RETRY_WAITS_SECONDS):
        time.sleep(wait)
        try:
            with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
                body = response.read().decode("utf-8", errors="replace")
            return json.loads(body) if body.strip() else []
        except urllib.error.HTTPError as error:
            last_error = f"HTTP {error.code}"
            if error.code not in (429, 502, 503, 504):
                break
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
            last_error = str(error)
    raise RuntimeError(f"crt.sh did not answer: {last_error}")


def summarize(rows: list, domain: str) -> dict:
    names: dict = {}
    for row in rows:
        issuer = re.search(r"O=([^,]+)", row.get("issuer_name", "") or "")
        for raw in (row.get("name_value", "") or "").splitlines():
            name = raw.strip().lower().rstrip(".")
            if not name or "@" in name or not (name == domain or name.endswith("." + domain)):
                continue
            entry = names.setdefault(name, {"name": name, "wildcard": name.startswith("*."), "certificates": 0,
                                            "first_not_before": None, "last_not_after": None, "issuers": set()})
            entry["certificates"] += 1
            before, after = row.get("not_before"), row.get("not_after")
            if before and (entry["first_not_before"] is None or before < entry["first_not_before"]):
                entry["first_not_before"] = before
            if after and (entry["last_not_after"] is None or after > entry["last_not_after"]):
                entry["last_not_after"] = after
            if issuer:
                entry["issuers"].add(issuer.group(1).strip('"'))
    ordered = sorted(names.values(), key=lambda entry: entry["name"])
    for entry in ordered:
        entry["issuers"] = sorted(entry["issuers"])
    return {"source": "crt.sh", "domain": domain, "certificate_rows": len(rows),
            "name_count": len(ordered), "names": ordered}


def main() -> int:
    parser = argparse.ArgumentParser(prog="cti-team hunt crtsh", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--domain", required=True, help="registered domain or subdomain, e.g. example.com")
    parser.add_argument("--exact", action="store_true", help="this name only, not its subdomains")
    parser.add_argument("--include-expired", action="store_true", help="also certificates that expired")
    parser.add_argument("--output", help="folder for the raw crt.sh answer (JSON)")
    arguments = parser.parse_args()

    domain = arguments.domain.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.match(domain):
        print(f"error: not a domain name: {arguments.domain!r}", file=sys.stderr)
        return 2
    try:
        rows = fetch(domain, arguments.exact, arguments.include_expired)
    except RuntimeError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    if arguments.output:
        folder = Path(arguments.output)
        folder.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        (folder / f"crtsh_domain_{stamp}.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
    print(json.dumps(summarize(rows, domain), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
