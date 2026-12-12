
#!/usr/bin/env python3

import argparse
import base64
import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

import requests
from dotenv import load_dotenv

API_URL = "https://www.virustotal.com/api/v3"
TIMEOUT = (15, 60)

# Public API: 4 requests per minute.
REQUEST_INTERVAL = 15.1

COLLECTIONS = {
    "file": "files",
    "ip": "ip_addresses",
    "domain": "domains",
    "url": "urls",
}

_last_request = 0.0


def get_api_key():
    load_dotenv()

    api_key = os.getenv("VIRUSTOTAL_API_KEY")

    if not api_key:
        raise RuntimeError(
            "VIRUSTOTAL_API_KEY is missing. "
            "Set it in secrets/cti-team.env or the environment."
        )

    return api_key


def api_get(endpoint, params=None):
    global _last_request

    elapsed = time.monotonic() - _last_request
    delay = REQUEST_INTERVAL - elapsed

    if delay > 0:
        time.sleep(delay)

    headers = {
        "x-apikey": get_api_key(),
        "Accept": "application/json",
    }

    url = f"{API_URL}/{endpoint.lstrip('/')}"

    try:
        response = requests.get(
            url,
            headers=headers,
            params=params,
            timeout=TIMEOUT,
        )
    except requests.RequestException as exc:
        raise RuntimeError(
            f"VirusTotal request failed: {exc}"
        ) from exc
    finally:
        _last_request = time.monotonic()

    try:
        payload = response.json()
    except ValueError:
        payload = None

    if response.status_code == 401:
        raise RuntimeError("VirusTotal authentication failed (HTTP 401).")

    if response.status_code == 403:
        message = "Access denied (HTTP 403)."

        if isinstance(payload, dict):
            error = payload.get("error", {})
            message = error.get("message", message)

        raise RuntimeError(
            f"VirusTotal access denied: {message} "
            "This endpoint or relationship may require a Premium API key."
        )

    if response.status_code == 429:
        raise RuntimeError(
            "VirusTotal rate limit exceeded (HTTP 429). "
            "Check your per-minute and daily quotas."
        )

    if not response.ok:
        message = response.text[:500]

        if isinstance(payload, dict):
            error = payload.get("error", {})
            message = error.get("message", message)

        raise RuntimeError(
            f"VirusTotal HTTP {response.status_code}: {message}"
        )

    if not isinstance(payload, dict):
        raise RuntimeError(
            "VirusTotal returned an invalid JSON response."
        )

    return payload


# VirusTotal URL identifier:
# URL-safe Base64 encoding without trailing '=' padding.
def encode_url(url):
    encoded = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("ascii")

    return encoded.rstrip("=")


def normalize_object_id(object_type, object_id):
    # Accept either a raw URL or an already encoded URL identifier.
    if object_type == "url" and object_id.startswith(("http://", "https://")):
        return encode_url(object_id)

    return object_id


def get_object(object_type, object_id):
    if object_type not in COLLECTIONS:
        raise ValueError(f"Unsupported object type: {object_type}")

    object_id = normalize_object_id(object_type, object_id)
    encoded_id = quote(object_id, safe="")

    collection = COLLECTIONS[object_type]

    return api_get(f"{collection}/{encoded_id}")


def get_relationship(
    object_type,
    object_id,
    relationship,
    limit=100,
):
    if object_type not in COLLECTIONS:
        raise ValueError(f"Unsupported object type: {object_type}")

    if not relationship or "/" in relationship:
        raise ValueError("Invalid relationship name.")

    object_id = normalize_object_id(object_type, object_id)

    collection = COLLECTIONS[object_type]
    encoded_id = quote(object_id, safe="")
    encoded_relationship = quote(relationship, safe="")

    endpoint = (
        f"{collection}/{encoded_id}/{encoded_relationship}"
    )

    results = []
    pages = []
    cursor = None

    while len(results) < limit:
        page_size = min(40, limit - len(results))

        params = {"limit": page_size}

        if cursor:
            params["cursor"] = cursor

        page = api_get(endpoint, params=params)
        pages.append(page)

        page_data = page.get("data", [])

        if not isinstance(page_data, list):
            raise RuntimeError(
                "Unexpected VirusTotal relationship response: "
                "'data' is not a list."
            )

        results.extend(page_data)

        cursor = (
            page.get("meta", {}).get("cursor")
            if isinstance(page.get("meta"), dict)
            else None
        )

        if not cursor or not page_data:
            break

    return {
        "object_type": object_type,
        "object_id": object_id,
        "relationship": relationship,
        "total_returned": len(results),
        "limit": limit,
        "data": results,
        "pages": pages,
        "next_cursor": cursor,
    }


def print_object_stats(result):
    data = result.get("data", {})
    attributes = data.get("attributes", {})

    if not attributes:
        return

    print(f"[+] Type: {data.get('type', 'unknown')}")
    print(f"[+] ID: {data.get('id', 'unknown')}")

    reputation = attributes.get("reputation")

    if reputation is not None:
        print(f"[+] Reputation: {reputation}")

    stats = attributes.get("last_analysis_stats")

    if isinstance(stats, dict):
        print("[+] Last analysis statistics:")

        for name, value in stats.items():
            print(f"    {name}: {value}")

    tags = attributes.get("tags")

    if isinstance(tags, list):
        print(f"[+] Tags: {', '.join(tags)}")


def print_relationship_stats(result):
    print(
        f"[+] Relationship: "
        f"{result['object_type']} / {result['relationship']}"
    )
    print(f"[+] Results: {result['total_returned']}")
    print(f"[+] Requested limit: {result['limit']}")

    if result.get("next_cursor"):
        print("[+] More results are available (pagination cursor retained).")


def save_report(data, output_dir, prefix="virustotal"):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(UTC).strftime(
        "%Y%m%d_%H%M%S"
    )

    output_path = output_dir / f"{prefix}_{timestamp}.json"

    with output_path.open("w", encoding="utf-8") as file_handle:
        json.dump(
            data,
            file_handle,
            indent=4,
            ensure_ascii=False,
        )

    print(f"[+] Report saved to: {output_path}")


def build_parser():
    parser = argparse.ArgumentParser(
        description="VirusTotal API v3 lookup and relationship tool"
    )

    queries = parser.add_mutually_exclusive_group(required=True)

    queries.add_argument(
        "--hash",
        help="File lookup by MD5, SHA1 or SHA256",
    )
    queries.add_argument(
        "--ip",
        help="IP address lookup",
    )
    queries.add_argument(
        "--domain",
        help="Domain lookup",
    )
    queries.add_argument(
        "--url",
        help="URL lookup",
    )
    queries.add_argument(
        "--relationship",
        nargs=3,
        metavar=("OBJECT_TYPE", "OBJECT_ID", "RELATIONSHIP"),
        help=(
            "Retrieve related objects. "
            "Example: --relationship ip 1.2.3.4 resolutions"
        ),
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=100,
        help="Maximum relationship results (default: 100)",
    )

    parser.add_argument(
        "--output",
        default="/tmp",
        help="JSON report directory (default: /tmp)",
    )

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not 1 <= args.limit <= 1000:
        parser.error("--limit must be between 1 and 1000")

    try:
        get_api_key()

        if args.hash:
            object_type = "file"
            object_id = args.hash

        elif args.ip:
            object_type = "ip"
            object_id = args.ip

        elif args.domain:
            object_type = "domain"
            object_id = args.domain

        elif args.url:
            object_type = "url"
            object_id = args.url

        else:
            object_type, object_id, relationship = args.relationship

            if object_type not in COLLECTIONS:
                parser.error(
                    "OBJECT_TYPE must be file, ip, domain or url"
                )

            print(
                f"[+] Querying {object_type}: {object_id} "
                f"-> {relationship}"
            )

            result = get_relationship(
                object_type,
                object_id,
                relationship,
                limit=args.limit,
            )

            print_relationship_stats(result)

            save_report(
                result,
                args.output,
                f"virustotal_{object_type}_{relationship}",
            )
            return

        print(f"[+] Querying VirusTotal: {object_type} {object_id}")

        result = get_object(object_type, object_id)

        print_object_stats(result)

        save_report(
            result,
            args.output,
            f"virustotal_{object_type}",
        )

    except (
        RuntimeError,
        ValueError,
        OSError,
    ) as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
