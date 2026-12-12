
#!/usr/bin/env python3

import argparse
import csv
import json
import os
import sys
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import requests
from dotenv import load_dotenv

API_URL = "https://threatfox-api.abuse.ch/api/v1/"
EXPORT_URL = "https://threatfox-api.abuse.ch/v2/files/exports/{}/full.csv.zip"

TIMEOUT = (15, 300)

DATABASE_NAME = "full.csv"
DATABASE_ZIP = "full.csv.zip"
DATABASE_TTL = 3600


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


def get_api_key():
    load_dotenv()

    api_key = os.getenv("THREATFOX_AUTH_KEY")

    if not api_key:
        raise RuntimeError(
            "THREATFOX_AUTH_KEY is missing. "
            "Set it in secrets/cti-team.env or the environment."
        )

    return api_key


def api_post(payload):
    api_key = get_api_key()

    headers = {
        "Auth-Key": api_key,
        "User-Agent": "ThreatFox-IOC-Client/1.0",
    }

    try:
        response = requests.post(
            API_URL,
            headers=headers,
            json=payload,
            timeout=TIMEOUT,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"ThreatFox API request failed: {exc}") from exc

    if response.status_code != 200:
        raise RuntimeError(
            f"ThreatFox API returned HTTP {response.status_code}: "
            f"{response.text[:500]}"
        )

    try:
        return response.json()
    except ValueError as exc:
        raise RuntimeError(
            f"ThreatFox returned invalid JSON: {response.text[:500]}"
        ) from exc


def query_ioc(ioc, exact_match=False):
    return api_post({
        "query": "search_ioc",
        "search_term": ioc,
        "exact_match": exact_match,
    })


def query_hash(file_hash):
    return api_post({
        "query": "search_hash",
        "hash": file_hash,
    })


def query_ioc_id(ioc_id):
    return api_post({
        "query": "ioc",
        "id": ioc_id,
    })


def query_tag(tag, limit):
    return api_post({
        "query": "taginfo",
        "tag": tag,
        "limit": limit,
    })


def query_malware(malware, limit):
    return api_post({
        "query": "malwareinfo",
        "malware": malware,
        "limit": limit,
    })


def query_recent(days):
    return api_post({
        "query": "get_iocs",
        "days": days,
    })


def query_label(malware, platform=None):
    payload = {
        "query": "get_label",
        "malware": malware,
    }

    if platform:
        payload["platform"] = platform

    return api_post(payload)


def query_reference_list(query):
    return api_post({"query": query})


def get_database_path(data_dir):
    return Path(data_dir) / DATABASE_NAME


def database_is_fresh(database_path):
    if not database_path.exists():
        return False

    age = datetime.now(UTC).timestamp() - database_path.stat().st_mtime
    return age < DATABASE_TTL


def download_database(data_dir):
    api_key = get_api_key()

    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    database_path = get_database_path(data_dir)
    zip_path = data_dir / DATABASE_ZIP

    url = EXPORT_URL.format(api_key)

    print("[+] Downloading ThreatFox full database...")

    try:
        response = requests.get(url, stream=True, timeout=TIMEOUT)
    except requests.RequestException as exc:
        raise RuntimeError(
            f"ThreatFox export request failed: {exc}"
        ) from exc

    print(f"[+] HTTP status: {response.status_code}")
    print(
        f"[+] Content-Type: "
        f"{response.headers.get('Content-Type', 'unknown')}"
    )
    print(
        f"[+] Content-Length: "
        f"{response.headers.get('Content-Length', 'unknown')}"
    )

    if response.status_code != 200:
        response.close()
        raise RuntimeError(
            f"ThreatFox export returned HTTP {response.status_code}"
        )

    try:
        with tempfile.NamedTemporaryFile(
            dir=data_dir,
            suffix=".zip",
            delete=False,
        ) as temporary_file:
            temporary_zip = Path(temporary_file.name)

            for chunk in response.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    temporary_file.write(chunk)
    finally:
        response.close()

    try:
        if not zipfile.is_zipfile(temporary_zip):
            with temporary_zip.open("rb") as file_handle:
                content_preview = file_handle.read(500)

            raise RuntimeError(
                "ThreatFox export response is not a ZIP archive. "
                f"Beginning of response: {content_preview!r}"
            )

        print("[+] Inspecting export archive...")

        with zipfile.ZipFile(temporary_zip, "r") as archive:
            csv_member = select_csv_member(archive.namelist(), "ThreatFox")
            print(f"[+] Extracting {csv_member}...")

            with archive.open(csv_member, "r") as source, tempfile.NamedTemporaryFile(
                mode="wb",
                dir=data_dir,
                suffix=".csv",
                delete=False,
            ) as destination:
                temporary_csv = Path(destination.name)

                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    destination.write(chunk)

        if temporary_csv.stat().st_size == 0:
            raise RuntimeError("The exported CSV file is empty.")

        # Check that the file is readable as CSV.
        with temporary_csv.open(
            "r",
            encoding="utf-8-sig",
            errors="replace",
            newline="",
        ) as file_handle:
            reader = csv.reader(file_handle)
            first_row = next(reader, None)

        if not first_row:
            raise RuntimeError("The exported CSV contains no records.")

        temporary_csv.replace(database_path)
        temporary_zip.replace(zip_path)

        print(f"[+] Database saved to: {database_path}")
        print(f"[+] Archive saved to: {zip_path}")

        return database_path

    except Exception:
        temporary_zip.unlink(missing_ok=True)

        if "temporary_csv" in locals():
            temporary_csv.unlink(missing_ok=True)

        raise


def ensure_database(data_dir, force_refresh=False):
    database_path = get_database_path(data_dir)

    if not force_refresh and database_is_fresh(database_path):
        print(f"[+] Using cached database: {database_path}")
        return database_path

    return download_database(data_dir)


def database_info(data_dir):
    database_path = get_database_path(data_dir)
    zip_path = Path(data_dir) / DATABASE_ZIP

    if not database_path.exists():
        print("[-] Local database not found.")
        return

    size_mb = database_path.stat().st_size / (1024 * 1024)
    modified = datetime.fromtimestamp(
        database_path.stat().st_mtime,
        tz=UTC,
    )

    print(f"Database: {database_path}")
    print(f"Size: {size_mb:.2f} MB")
    print(f"Last update: {modified.isoformat()}")
    print(f"Cache status: {'fresh' if database_is_fresh(database_path) else 'expired'}")

    if zip_path.exists():
        zip_size_mb = zip_path.stat().st_size / (1024 * 1024)
        print(f"Archive: {zip_path} ({zip_size_mb:.2f} MB)")

    record_count = 0

    with database_path.open(
        "r",
        encoding="utf-8-sig",
        errors="replace",
        newline="",
    ) as file_handle:
        for _ in csv.reader(file_handle):
            record_count += 1

    print(f"CSV rows: {record_count}")


def search_database(data_dir, term, limit):
    database_path = ensure_database(data_dir)

    matches = []
    total_matches = 0
    term_lower = term.casefold()

    print(f"[+] Searching local ThreatFox database for: {term}")

    with database_path.open(
        "r",
        encoding="utf-8-sig",
        errors="replace",
        newline="",
    ) as file_handle:
        header = None
        data_lines = []

        for line in file_handle:
            if line.startswith("#"):
                # The column names are on the last comment line with commas.
                candidate = line.lstrip("#").strip()
                if candidate.count(",") >= 2:
                    header = [
                        name.strip()
                        for name in next(
                            csv.reader([candidate], skipinitialspace=True)
                        )
                    ]
            elif line.strip():
                data_lines.append(line)

        for row in csv.reader(data_lines, skipinitialspace=True):
            if any(term_lower in field.casefold() for field in row):
                total_matches += 1

                if len(matches) < limit:
                    matches.append(
                        dict(zip(header, row, strict=False)) if header else row
                    )

    return {
        "query": term,
        "total_matches": total_matches,
        "displayed_matches": len(matches),
        "data": matches,
    }


def save_report(data, output_dir, prefix="threatfox"):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    output_path = output_dir / f"{prefix}_{timestamp}.json"

    with output_path.open("w", encoding="utf-8") as file_handle:
        json.dump(data, file_handle, indent=4, ensure_ascii=False)

    print(f"[+] Report saved to: {output_path}")


def print_stats(data):
    if isinstance(data, dict):
        query_status = data.get("query_status")

        if query_status:
            print(f"[+] Query status: {query_status}")

        results = data.get("data")

        if isinstance(results, (list, dict)):
            print(f"[+] Results: {len(results)}")

        if "total_matches" in data:
            print(f"[+] Matches: {data['total_matches']}")
            print(f"[+] Displayed: {data['displayed_matches']}")


def build_parser():
    parser = argparse.ArgumentParser(
        description="ThreatFox IOC lookup and database search tool"
    )

    queries = parser.add_mutually_exclusive_group(required=True)

    queries.add_argument(
        "--ioc",
        help="Search for an IOC (IP, domain, URL, IP:port, etc.)",
    )
    queries.add_argument(
        "--hash",
        help="Search for IOCs associated with an MD5 or SHA256 hash",
    )
    queries.add_argument(
        "--ioc-id",
        help="Retrieve an IOC by its ThreatFox ID",
    )
    queries.add_argument(
        "--tag",
        help="Search IOCs associated with a tag",
    )
    queries.add_argument(
        "--malware",
        help="Search IOCs associated with a malware family",
    )
    queries.add_argument(
        "--recent",
        type=int,
        metavar="DAYS",
        help="Retrieve recent IOCs (1-7 days)",
    )
    queries.add_argument(
        "--label",
        help="Identify a malware label",
    )
    queries.add_argument(
        "--malware-list",
        action="store_true",
        help="Retrieve the supported malware family list",
    )
    queries.add_argument(
        "--types",
        action="store_true",
        help="Retrieve supported IOC and threat types",
    )
    queries.add_argument(
        "--tag-list",
        action="store_true",
        help="Retrieve the known tag list",
    )
    queries.add_argument(
        "--search",
        help="Search the downloaded full CSV database locally",
    )
    queries.add_argument(
        "--download-database",
        "--refresh-database",
        dest="refresh_database",
        action="store_true",
        help="Download or refresh the full CSV database",
    )
    queries.add_argument(
        "--database-info",
        action="store_true",
        help="Display local database information",
    )

    parser.add_argument(
        "--exact",
        action="store_true",
        help="Use exact matching for --ioc (default: wildcard search)",
    )
    parser.add_argument(
        "--platform",
        choices=["win", "osx", "apk", "jar", "elf"],
        help="Platform filter for --label",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=100,
        help="Maximum number of results to retain (default: 100, max: 1000)",
    )
    parser.add_argument(
        "--output",
        default="/tmp",
        help="Output directory for JSON reports (default: /tmp)",
    )
    parser.add_argument(
        "--data-dir",
        default="data",
        help="Database directory (default: data)",
    )

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.limit < 1 or args.limit > 1000:
        parser.error("--limit must be between 1 and 1000")

    if args.recent is not None and not 1 <= args.recent <= 7:
        parser.error("--recent must be between 1 and 7")

    try:
        if args.database_info:
            database_info(args.data_dir)
            return

        if args.refresh_database:
            download_database(args.data_dir)
            return

        if args.search:
            result = search_database(
                args.data_dir,
                args.search,
                args.limit,
            )
            print_stats(result)
            save_report(result, args.output, "threatfox_search")
            return

        if args.ioc:
            result = query_ioc(args.ioc, args.exact)
            prefix = "threatfox_ioc"

        elif args.hash:
            result = query_hash(args.hash)
            prefix = "threatfox_hash"

        elif args.ioc_id:
            result = query_ioc_id(args.ioc_id)
            prefix = "threatfox_id"

        elif args.tag:
            result = query_tag(args.tag, args.limit)
            prefix = "threatfox_tag"

        elif args.malware:
            result = query_malware(args.malware, args.limit)
            prefix = "threatfox_malware"

        elif args.recent is not None:
            result = query_recent(args.recent)
            prefix = "threatfox_recent"

        elif args.label:
            result = query_label(args.label, args.platform)
            prefix = "threatfox_label"

        elif args.malware_list:
            result = query_reference_list("malware_list")
            prefix = "threatfox_malware_list"

        elif args.types:
            result = query_reference_list("types")
            prefix = "threatfox_types"

        elif args.tag_list:
            result = query_reference_list("tag_list")
            prefix = "threatfox_tag_list"

        else:
            parser.error("No valid query selected")
            return

        print_stats(result)
        save_report(result, args.output, prefix)

    except (
        requests.RequestException,
        RuntimeError,
        ValueError,
        OSError,
        zipfile.BadZipFile,
    ) as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
