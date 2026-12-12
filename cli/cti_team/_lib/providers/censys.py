
#!/usr/bin/env python3

import argparse
import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import quote

import requests
from dotenv import load_dotenv

API_BASE = "https://api.platform.censys.io/v3/global/asset"
REQUEST_TIMEOUT = 30

MAX_HOSTS_PER_REQUEST = 100
MAX_CERTIFICATES_PER_REQUEST = 1000
MAX_WEB_PROPERTIES_PER_REQUEST = 100


def get_api_key():
    load_dotenv()
    token = os.getenv("CENSYS_PAT")

    if not token:
        raise ValueError(
            "CENSYS_PAT is not set. Add your Censys Personal Access Token "
            "to secrets/cti-team.env."
        )

    return token


def create_session():
    session = requests.Session()
    session.headers.update({
        "Authorization": f"Bearer {get_api_key()}",
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": "censys-ioc-tool/1.0",
    })
    return session


def validate_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise argparse.ArgumentTypeError(f"Invalid IP address: {value}") from None


def validate_fingerprint(value):
    value = value.lower().replace(":", "")

    if not re.fullmatch(r"[a-f0-9]{64}", value):
        raise argparse.ArgumentTypeError(
            f"Invalid SHA-256 certificate fingerprint: {value}"
        )

    return value


def validate_web_property(value):
    if not value or ":" not in value:
        raise argparse.ArgumentTypeError(
            "Web property must use hostname:port format, e.g. example.com:443"
        )

    hostname, port = value.rsplit(":", 1)

    if not hostname or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise argparse.ArgumentTypeError(f"Invalid web property: {value}")

    return f"{hostname.lower()}:{int(port)}"


def api_request(
    session, method, endpoint, params=None, json_body=None, headers=None
):
    url = f"{API_BASE}/{endpoint}"

    try:
        response = session.request(
            method,
            url,
            params=params,
            json=json_body,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"Connection error: {exc}") from exc

    if response.status_code == 401:
        raise RuntimeError("Authentication failed. Check your CENSYS_PAT.")
    if response.status_code == 403:
        raise RuntimeError(
            "Access denied. This endpoint may not be available on your "
            "Censys plan, or your account may lack the required permissions."
        )
    if response.status_code == 404:
        raise RuntimeError("Asset not found.")
    if response.status_code == 429:
        raise RuntimeError("Rate limit or concurrency limit exceeded.")
    if response.status_code == 503:
        raise RuntimeError("Censys API rate limit exceeded (HTTP 503).")

    if not response.ok:
        try:
            details = response.json()
        except ValueError:
            details = response.text[:1000]

        raise RuntimeError(
            f"Censys API error ({response.status_code}): {details}"
        )

    return response


def save_json(data, output_dir, filename):
    output_dir.mkdir(parents=True, exist_ok=True)
    output_file = output_dir / filename

    with output_file.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)

    print(f"[+] Saved: {output_file}")


def save_pem(content, output_dir, fingerprint):
    output_dir.mkdir(parents=True, exist_ok=True)
    output_file = output_dir / f"{fingerprint}.pem"
    output_file.write_bytes(content)
    print(f"[+] Saved: {output_file}")


def build_params(args):
    params = {}

    if args.at_time:
        params["at_time"] = args.at_time

    if args.fields:
        params["fields"] = args.fields

    return params or None


def lookup_single(session, asset_type, asset_id, args):
    encoded_id = quote(asset_id, safe="")
    endpoint = f"{asset_type}/{encoded_id}"

    response = api_request(
        session,
        "GET",
        endpoint,
        params=build_params(args),
    )

    if asset_type == "certificate" and args.raw_certificate:
        save_pem(response.content, args.output, asset_id)
        return

    data = response.json()
    save_json(data, args.output, f"{asset_type}_{asset_id.replace(':', '_')}.json")


def lookup_bulk(session, asset_type, asset_ids, args):
    limits = {
        "host": MAX_HOSTS_PER_REQUEST,
        "certificate": MAX_CERTIFICATES_PER_REQUEST,
        "webproperty": MAX_WEB_PROPERTIES_PER_REQUEST,
    }

    body_keys = {
        "host": "host_ids",
        "certificate": "certificate_ids",
        "webproperty": "webproperty_ids",
    }

    limit = limits[asset_type]
    body_key = body_keys[asset_type]

    for offset in range(0, len(asset_ids), limit):
        batch = asset_ids[offset:offset + limit]
        body = {body_key: batch}

        if args.at_time:
            body["at_time"] = args.at_time

        response = api_request(
            session,
            "POST",
            asset_type,
            params={"fields": args.fields} if args.fields else None,
            json_body=body,
        )

        data = response.json()
        batch_number = offset // limit + 1

        save_json(
            data,
            args.output,
            f"{asset_type}_bulk_{batch_number:03d}.json",
        )


def main():
    parser = argparse.ArgumentParser(
        description="Censys Platform API lookup tool (Free API endpoints)."
    )

    parser.add_argument(
        "--ip",
        nargs="+",
        type=validate_ip,
        help="Look up one or more host IP addresses.",
    )
    parser.add_argument(
        "--certificate",
        nargs="+",
        type=validate_fingerprint,
        help="Look up one or more SHA-256 certificate fingerprints.",
    )
    parser.add_argument(
        "--web-property",
        nargs="+",
        type=validate_web_property,
        help="Look up one or more web properties (hostname:port).",
    )
    parser.add_argument(
        "--raw-certificate",
        action="store_true",
        help="Retrieve the raw PEM certificate. Requires one --certificate.",
    )
    parser.add_argument(
        "--at-time",
        help="Retrieve asset data at an RFC3339 timestamp.",
    )
    parser.add_argument(
        "--fields",
        help="Comma-separated list of fields to return.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data"),
        help="Output directory (default: data/).",
    )

    args = parser.parse_args()

    if not any([args.ip, args.certificate, args.web_property]):
        parser.error("Specify at least one of --ip, --certificate or --web-property.")

    if args.raw_certificate:
        if not args.certificate or len(args.certificate) != 1:
            parser.error("--raw-certificate requires exactly one --certificate.")

        if args.ip or args.web_property:
            parser.error("--raw-certificate cannot be combined with other lookups.")

    try:
        session = create_session()

        lookups = [
            ("host", args.ip),
            ("certificate", args.certificate),
            ("webproperty", args.web_property),
        ]

        for asset_type, asset_ids in lookups:
            if not asset_ids:
                continue

            if args.raw_certificate:
                fingerprint = asset_ids[0]
                response = api_request(
                    session,
                    "GET",
                    f"certificate/{quote(fingerprint, safe='')}/raw",
                    params={"at_time": args.at_time} if args.at_time else None,
                    headers={"Accept": "application/x-pem-file"},
                )
                save_pem(response.content, args.output, fingerprint)

            elif len(asset_ids) == 1:
                lookup_single(session, asset_type, asset_ids[0], args)

            else:
                lookup_bulk(session, asset_type, asset_ids, args)

    except (ValueError, RuntimeError) as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
