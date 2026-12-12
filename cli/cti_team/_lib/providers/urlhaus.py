
#!/usr/bin/env python3

import argparse
import csv
import io
import json
import os
import re
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath

import requests
from dotenv import load_dotenv

URLHAUS_API = "https://urlhaus-api.abuse.ch/v1"
URLHAUS_EXPORT_API = "https://urlhaus-api.abuse.ch/v2/files/exports"

DB_FILENAME = "full.csv.zip"
DB_CSV_MAX_AGE = timedelta(hours=24)
REQUEST_TIMEOUT = 30


def get_api_key() -> str:
    api_key = os.getenv("URLHAUS_AUTH_KEY")

    if not api_key:
        raise RuntimeError("Missing URLHAUS_AUTH_KEY in secrets/cti-team.env")

    return api_key


def get_headers() -> dict:
    return {"Auth-Key": get_api_key()}


def save_report(
    result: dict,
    indicator: str,
    indicator_type: str,
    destination: str
) -> Path:
    output_dir = Path(destination)
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    filename = f"urlhaus_{indicator_type}_{timestamp}.json"
    filepath = output_dir / filename

    report = {
        "indicator": indicator,
        "type": indicator_type,
        "timestamp": timestamp,
        "source": "URLhaus",
        "results": result
    }

    with filepath.open("w", encoding="utf-8") as f:
        json.dump(report, f, indent=4)

    print(f"[+] Report saved: {filepath}")
    return filepath


def post_query(endpoint: str, data: dict) -> dict:
    response = requests.post(
        f"{URLHAUS_API}/{endpoint}/",
        headers=get_headers(),
        data=data,
        timeout=REQUEST_TIMEOUT
    )

    response.raise_for_status()
    return response.json()


def get_query(endpoint: str, limit: int) -> dict:
    url = f"{URLHAUS_API}/{endpoint}/limit/{limit}/"

    response = requests.get(
        url,
        headers=get_headers(),
        timeout=REQUEST_TIMEOUT
    )

    response.raise_for_status()
    return response.json()


def query_urlhaus(indicator: str, indicator_type: str) -> dict:
    if indicator_type == "url":
        return post_query("url", {"url": indicator})

    if indicator_type in ("ip", "domain"):
        return post_query("host", {"host": indicator})

    if indicator_type == "url-id":
        return post_query("urlid", {"urlid": indicator})

    if indicator_type == "hash":
        if re.fullmatch(r"[a-fA-F0-9]{32}", indicator):
            data = {"md5_hash": indicator}
        elif re.fullmatch(r"[a-fA-F0-9]{64}", indicator):
            data = {"sha256_hash": indicator}
        else:
            raise ValueError("Hash must be a valid MD5 or SHA-256 hash")

        return post_query("payload", data)

    if indicator_type == "tag":
        return post_query("tag", {"tag": indicator})

    if indicator_type == "signature":
        return post_query("signature", {"signature": indicator})

    raise ValueError(f"Unsupported indicator type: {indicator_type}")


def query_recent(endpoint: str, limit: int) -> dict:
    return get_query(endpoint, limit)


def validate_zip_members(zip_ref: zipfile.ZipFile) -> None:
    for member in zip_ref.namelist():
        path = PurePosixPath(member)

        if path.is_absolute() or ".." in path.parts:
            raise RuntimeError(f"Unsafe path in URLhaus archive: {member}")


# Pick the data member of an export archive.
#
# Prefer a single `.csv` member. Otherwise accept a single non-directory
# member (the export is sometimes named `csv.txt`). Zero or several
# candidates are an error, because guessing could load the wrong file.
def select_csv_member(member_names: list[str], label: str) -> str:
    files = [name for name in member_names if not name.endswith("/")]
    csv_files = [name for name in files if name.lower().endswith(".csv")]

    for candidates in (csv_files, files):
        if len(candidates) == 1:
            return candidates[0]
        if len(candidates) > 1:
            break

    raise RuntimeError(
        f"Expected one data file in {label} archive, found {len(csv_files)} "
        f"CSV and {len(files)} file(s). Archive contents: {member_names}"
    )


def download_database(destination: str) -> Path:
    output_dir = Path(destination)
    output_dir.mkdir(parents=True, exist_ok=True)

    archive = output_dir / DB_FILENAME

    # Check whether the extracted CSV is already fresh.
    if archive.exists():
        with zipfile.ZipFile(archive, "r") as zip_ref:
            validate_zip_members(zip_ref)
            csv_member = select_csv_member(zip_ref.namelist(), "URLhaus")

        database = output_dir / csv_member

        if database.exists():
            file_age = (
                datetime.now(UTC)
                - datetime.fromtimestamp(
                    database.stat().st_mtime,
                    tz=UTC
                )
            )

            if file_age < DB_CSV_MAX_AGE:
                print(f"[+] Using existing database: {database}")
                return database

            print("[+] Database older than 24 hours. Updating...")
        else:
            print("[+] CSV not extracted. Updating database...")

    else:
        print("[+] URLhaus database not found. Downloading...")

    url = f"{URLHAUS_EXPORT_API}/{get_api_key()}/full.csv.zip"

    response = requests.get(url, timeout=180)

    if not response.ok:
        # Do not use raise_for_status(): its message contains the URL,
        # and the Auth-Key is part of the export URL path.
        raise RuntimeError(
            f"Export download failed (HTTP {response.status_code}): "
            f"{response.text[:300]}"
        )

    # Atomic archive write.
    temp_file = archive.with_suffix(archive.suffix + ".tmp")
    temp_file.write_bytes(response.content)
    temp_file.replace(archive)

    print(f"[+] Archive downloaded: {archive}")

    # Extract the archive.
    with zipfile.ZipFile(archive, "r") as zip_ref:
        validate_zip_members(zip_ref)

        csv_member = select_csv_member(zip_ref.namelist(), "URLhaus")

        zip_ref.extractall(output_dir)

    database = output_dir / csv_member

    if not database.exists():
        raise RuntimeError(f"Extracted CSV not found: {database}")

    print(f"[+] Database extracted: {database}")
    return database


def search_database(database: Path, search_term: str) -> dict:
    matches = []
    search_term = search_term.lower()

    print(f"[+] Searching URLhaus database: {database}")

    with database.open("r", encoding="utf-8", errors="replace") as f:
        lines = []
        header = None

        for line in f:
            if line.startswith("#"):
                # The column names are on the last comment line that looks
                # like a header (quoted or not), e.g. '# id,dateadded,url,...'.
                candidate = line.lstrip("# ").strip()

                if candidate.count(",") >= 2:
                    header = candidate + "\n"

                continue

            if line.strip():
                lines.append(line)

    if header is None:
        raise RuntimeError("URLhaus CSV has no header line.")

    reader = csv.DictReader(
        io.StringIO(header + "".join(lines)),
        skipinitialspace=True,
    )

    for row in reader:
        searchable_values = [
            str(value) for value in row.values()
            if value is not None
        ]

        if search_term in " ".join(searchable_values).lower():
            matches.append(row)

    print(f"[+] Matches found: {len(matches)}")

    return {
        "query_status": "ok" if matches else "no_results",
        "search_term": search_term,
        "match_count": len(matches),
        "matches": matches
    }


def print_result_summary(result: dict) -> None:
    status = result.get("query_status", "unknown")

    if status == "no_results":
        print("[-] No results found")
        return

    if status != "ok":
        print(f"[!] URLhaus response status: {status}")
        print(json.dumps(result, indent=4))
        return

    print("[+] Results found")

    for key in ("url_count", "payload_count", "firstseen", "lastseen"):
        if key in result:
            print(f"    {key}: {result[key]}")

    for key in ("urls", "payloads", "matches"):
        if key in result and isinstance(result[key], list):
            print(f"    {key}: {len(result[key])}")


def parse_args():
    parser = argparse.ArgumentParser(
        description="URLhaus IOC hunting tool"
    )

    group = parser.add_mutually_exclusive_group(required=True)

    group.add_argument("--url", help="Look up an exact URL")
    group.add_argument("--ip", help="Look up an IP address")
    group.add_argument("--domain", help="Look up a domain or hostname")
    group.add_argument("--url-id", help="Look up a URLhaus URL ID")
    group.add_argument("--hash", help="Look up an MD5 or SHA-256 payload hash")
    group.add_argument("--tag", help="Look up a URLhaus tag")
    group.add_argument("--signature", help="Look up a URLhaus malware signature")
    group.add_argument(
        "--recent-urls",
        action="store_true",
        help="Retrieve recently added URLs (past 3 days)"
    )
    group.add_argument(
        "--recent-payloads",
        action="store_true",
        help="Retrieve recently seen payloads (past 3 days)"
    )
    group.add_argument(
        "--search",
        help="Search the local full URLhaus CSV using a substring"
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=1000,
        choices=range(1, 1001),
        metavar="1-1000",
        help="Maximum results for recent feeds (default: 1000)"
    )

    parser.add_argument(
        "--output",
        default="./data",
        help="Report destination directory (default: ./data)"
    )

    parser.add_argument(
        "--data-dir",
        default="data",
        help="URLhaus database directory (default: data)"
    )

    return parser.parse_args()


def main():
    load_dotenv()
    args = parse_args()

    try:
        if args.url:
            indicator, indicator_type = args.url, "url"

        elif args.ip:
            indicator, indicator_type = args.ip, "ip"

        elif args.domain:
            indicator, indicator_type = args.domain, "domain"

        elif args.url_id:
            indicator, indicator_type = args.url_id, "url-id"

        elif args.hash:
            indicator, indicator_type = args.hash, "hash"

        elif args.tag:
            indicator, indicator_type = args.tag, "tag"

        elif args.signature:
            indicator, indicator_type = args.signature, "signature"

        elif args.recent_urls:
            indicator = f"recent URLs (limit {args.limit})"
            indicator_type = "recent-urls"

        elif args.recent_payloads:
            indicator = f"recent payloads (limit {args.limit})"
            indicator_type = "recent-payloads"

        else:
            indicator, indicator_type = args.search, "local-search"

        if args.search:
            database = download_database(args.data_dir)
            result = search_database(database, args.search)

        elif args.recent_urls:
            result = query_recent("urls/recent", args.limit)

        elif args.recent_payloads:
            result = query_recent("payloads/recent", args.limit)

        else:
            result = query_urlhaus(indicator, indicator_type)

        print_result_summary(result)
        save_report(
            result,
            indicator,
            indicator_type,
            args.output
        )

    except (requests.RequestException, RuntimeError, ValueError) as e:
        print(f"[!] Error: {e}")

    except zipfile.BadZipFile:
        print("[!] Invalid URLhaus ZIP archive")

    except (OSError, csv.Error) as e:
        print(f"[!] File or CSV error: {e}")


if __name__ == "__main__":
    main()
