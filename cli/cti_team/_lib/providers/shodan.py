
#!/usr/bin/env python3

import argparse
import ipaddress
import json
import os
import re
import sys
from pathlib import Path

import requests
from dotenv import load_dotenv

API_BASE = "https://api.shodan.io"
INTERNETDB_BASE = "https://internetdb.shodan.io"
REQUEST_TIMEOUT = 30


def get_api_key():
    load_dotenv()
    api_key = os.getenv("SHODAN_API_KEY")

    if not api_key:
        raise ValueError(
            "SHODAN_API_KEY is not set. Add your API key to secrets/cti-team.env."
        )

    return api_key


def validate_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise argparse.ArgumentTypeError(f"Invalid IP address: {value}") from None


def validate_domain(value):
    value = value.strip().lower().rstrip(".")

    if not value or len(value) > 253:
        raise argparse.ArgumentTypeError(f"Invalid domain: {value}")

    if not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
        value,
    ):
        raise argparse.ArgumentTypeError(f"Invalid domain: {value}")

    return value


def positive_int(value):
    try:
        number = int(value)
        if number < 1:
            raise ValueError
        return number
    except ValueError:
        raise argparse.ArgumentTypeError("Value must be a positive integer.") from None


def create_session():
    session = requests.Session()
    session.headers.update({
        "Accept": "application/json",
        "User-Agent": "shodan-ioc-tool/1.0",
    })
    return session


def api_get(session, endpoint, api_key, params=None):
    request_params = dict(params or {})
    request_params["key"] = api_key

    return request(
        session,
        "GET",
        f"{API_BASE}/{endpoint.lstrip('/')}",
        params=request_params,
    )


def request(session, method, url, params=None):
    try:
        response = session.request(
            method,
            url,
            params=params,
            timeout=REQUEST_TIMEOUT,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"Connection error: {exc}") from exc

    if response.status_code == 401:
        raise RuntimeError("Authentication failed. Check your SHODAN_API_KEY.")

    if response.status_code == 403:
        raise RuntimeError(
            "Access denied. This API operation may require a paid Shodan plan "
            "or additional query credits."
        )

    if response.status_code == 404:
        raise RuntimeError("No data found for this lookup.")

    if response.status_code == 429:
        raise RuntimeError("Shodan rate limit exceeded.")

    if not response.ok:
        try:
            details = response.json()
        except ValueError:
            details = response.text[:1000]

        raise RuntimeError(
            f"Shodan API error ({response.status_code}): {details}"
        )

    return response


def safe_filename(value):
    return re.sub(r"[^a-zA-Z0-9_.-]", "_", str(value))


def save_json(data, output_dir, filename):
    output_dir.mkdir(parents=True, exist_ok=True)
    output_file = output_dir / filename

    with output_file.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)

    print(f"[+] Saved: {output_file}")


def lookup_host(session, api_key, ip, args):
    params = {
        "history": str(args.history).lower(),
        "minify": str(args.minify).lower(),
    }

    response = api_get(
        session,
        f"shodan/host/{ip}",
        api_key,
        params,
    )

    save_json(response.json(), args.output, f"host_{ip}.json")


def lookup_internetdb(session, ip, args):
    response = request(
        session,
        "GET",
        f"{INTERNETDB_BASE}/{ip}",
    )

    save_json(response.json(), args.output, f"internetdb_{ip}.json")


def lookup_domain(session, api_key, domain, args):
    params = {
        "history": str(args.dns_history).lower(),
        "page": args.page,
    }

    if args.dns_type:
        params["type"] = args.dns_type.upper()

    response = api_get(
        session,
        f"dns/domain/{domain}",
        api_key,
        params,
    )

    save_json(response.json(), args.output, f"dns_{domain}.json")


def dns_lookup(session, api_key, operation, values, args):
    endpoint = f"dns/{operation}"
    parameter = "hostnames" if operation == "resolve" else "ips"

    response = api_get(
        session,
        endpoint,
        api_key,
        {parameter: ",".join(values)},
    )

    save_json(
        response.json(),
        args.output,
        f"dns_{operation}_{len(values)}_items.json",
    )


def search_hosts(session, api_key, query, args):
    all_matches = []
    total = None
    page = 1

    while len(all_matches) < args.limit:
        params = {
            "query": query,
            "page": page,
            "minify": "false",
        }

        if args.facets:
            params["facets"] = args.facets

        response = api_get(
            session,
            "shodan/host/search",
            api_key,
            params,
        )

        result = response.json()

        if total is None:
            total = result.get("total", 0)

        matches = result.get("matches", [])

        if not matches:
            break

        remaining = args.limit - len(all_matches)
        all_matches.extend(matches[:remaining])

        if len(matches) < 100:
            break

        page += 1

    output = {
        "query": query,
        "total": total,
        "returned": len(all_matches),
        "matches": all_matches,
    }

    if args.facets:
        output["facets"] = result.get("facets", {})

    save_json(
        output,
        args.output,
        f"search_{safe_filename(query)}.json",
    )

    print(f"[+] Results: {len(all_matches)} / {total}")


def count_hosts(session, api_key, query, args):
    params = {"query": query}

    if args.facets:
        params["facets"] = args.facets

    response = api_get(
        session,
        "shodan/host/count",
        api_key,
        params,
    )

    save_json(
        response.json(),
        args.output,
        f"count_{safe_filename(query)}.json",
    )


def get_search_metadata(session, api_key, endpoint, args):
    response = api_get(
        session,
        f"shodan/host/search/{endpoint}",
        api_key,
    )

    save_json(
        response.json(),
        args.output,
        f"search_{endpoint}.json",
    )


def account_profile(session, api_key, args):
    response = api_get(
        session,
        "account/profile",
        api_key,
    )

    save_json(response.json(), args.output, "account_profile.json")


def main():
    parser = argparse.ArgumentParser(
        description="Shodan IOC lookup and enrichment tool."
    )

    parser.add_argument(
        "--ip",
        nargs="+",
        type=validate_ip,
        help="Shodan host lookup for one or more IP addresses.",
    )

    parser.add_argument(
        "--internetdb",
        nargs="+",
        type=validate_ip,
        help="InternetDB lookup for one or more IP addresses (no API key).",
    )

    parser.add_argument(
        "--domain",
        nargs="+",
        type=validate_domain,
        help="DNS information for one or more domains.",
    )

    parser.add_argument(
        "--resolve",
        nargs="+",
        type=validate_domain,
        help="Resolve hostnames to IP addresses.",
    )

    parser.add_argument(
        "--reverse",
        nargs="+",
        type=validate_ip,
        help="Reverse DNS lookup for IP addresses.",
    )

    parser.add_argument(
        "--search",
        help="Search Shodan using its query syntax.",
    )

    parser.add_argument(
        "--count",
        help="Count Shodan search results without retrieving banners.",
    )

    parser.add_argument(
        "--filters",
        action="store_true",
        help="Retrieve available search filters.",
    )

    parser.add_argument(
        "--facets",
        action="store_true",
        help="Retrieve available search facets.",
    )

    parser.add_argument(
        "--profile",
        action="store_true",
        help="Retrieve Shodan account information.",
    )

    parser.add_argument(
        "--history",
        action="store_true",
        help="Include historical banners in IP lookups.",
    )

    parser.add_argument(
        "--minify",
        action="store_true",
        help="Return only general host information and ports.",
    )

    parser.add_argument(
        "--dns-history",
        action="store_true",
        help="Include historical DNS records.",
    )

    parser.add_argument(
        "--dns-type",
        choices=["A", "AAAA", "CNAME", "NS", "SOA", "MX", "TXT"],
        help="Filter DNS records by record type.",
    )

    parser.add_argument(
        "--page",
        type=positive_int,
        default=1,
        help="DNS domain lookup page (default: 1).",
    )

    parser.add_argument(
        "--limit",
        type=positive_int,
        default=100,
        help="Maximum number of search results to retrieve (default: 100).",
    )

    parser.add_argument(
        "--search-facets",
        dest="facets",
        help="Comma-separated search facets, e.g. country,port,org.",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data"),
        help="Output directory (default: data/).",
    )

    args = parser.parse_args()

    actions = [
        args.ip,
        args.internetdb,
        args.domain,
        args.resolve,
        args.reverse,
        args.search,
        args.count,
        args.filters,
        args.facets,
        args.profile,
    ]

    if not any(actions):
        parser.error("Specify at least one lookup or search operation.")

    if args.limit > 10000:
        parser.error("--limit cannot exceed 10000.")

    needs_api_key = any([
        args.ip,
        args.domain,
        args.resolve,
        args.reverse,
        args.search,
        args.count,
        args.filters,
        args.facets,
        args.profile,
    ])

    try:
        session = create_session()
        api_key = get_api_key() if needs_api_key else None

        for ip in args.ip or []:
            lookup_host(session, api_key, ip, args)

        for ip in args.internetdb or []:
            lookup_internetdb(session, ip, args)

        for domain in args.domain or []:
            lookup_domain(session, api_key, domain, args)

        if args.resolve:
            dns_lookup(session, api_key, "resolve", args.resolve, args)

        if args.reverse:
            dns_lookup(session, api_key, "reverse", args.reverse, args)

        if args.search:
            search_hosts(session, api_key, args.search, args)

        if args.count:
            count_hosts(session, api_key, args.count, args)

        if args.filters:
            get_search_metadata(session, api_key, "filters", args)

        if args.facets is True:
            get_search_metadata(session, api_key, "facets", args)

        if args.profile:
            account_profile(session, api_key, args)

    except (ValueError, RuntimeError) as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
