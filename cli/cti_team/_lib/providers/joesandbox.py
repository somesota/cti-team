#!/usr/bin/env python3
# Joe Sandbox Web API v2 client: look up analyses and download reports and artifacts.
#
# Read-only CLI for the lab. It queries https://www.joesandbox.com/api/ (or an
# on-premise server), lists and searches analyses, prints a digest of one
# analysis and downloads its reports (html, json, irjson, pdf, iocjson, misp,
# stix, ...) and artifacts (pcap, bins, memdumps, unpackpe, shoots, ...).
#
# Submission of samples is deliberately not exposed on the command line: the
# lab never executes a sample (RULE 0 of CLAUDE.md), and submitting one to a
# sandbox is a detonation. The `JoeSandboxClient` class keeps the submission
# methods for a user who calls it from their own Python, behind JBX_ACCEPT_TAC.

import argparse
import hashlib
import json
import math
import os
import re
import sys
from collections import deque
from datetime import UTC, datetime
from pathlib import Path

import requests
from dotenv import load_dotenv

DEFAULT_API_URL = "https://www.joesandbox.com/api/"
DEFAULT_TIMEOUT = 300
USER_AGENT = "cti-team-joesandbox/0.2"

# Resource types accepted by v2/analysis/download. Which of them an analysis
# produced depends on the sample and on the account's permissions.
DOWNLOAD_TYPES = (
    "html", "json", "jsonfixed", "lightjson", "lightjsonfixed",
    "irjson", "irjsonfixed", "pdf", "lightpdf", "xml", "executive",
    "classhtml", "classxml", "clusterxml", "openioc", "maec", "misp",
    "misplight", "stix", "csv", "iocjson", "shoots", "graphreports",
    "sample", "cookbook", "bins", "unpackpe", "unpack", "ida", "pcap",
    "pcapunified", "pcapsslinspection", "memstrings", "binstrings",
    "memdumps", "yara",
)

# Types whose payload is text. An API error for these arrives as JSON, which
# the API also uses for the payload of some of them (iocjson, irjson, ...).
TEXTUAL_DOWNLOAD_TYPES = frozenset({
    "html", "json", "jsonfixed", "lightjson", "lightjsonfixed", "irjson",
    "irjsonfixed", "xml", "classhtml", "classxml", "clusterxml", "openioc",
    "maec", "misp", "misplight", "stix", "csv", "iocjson", "memstrings",
    "binstrings", "yara",
})

# Types that hold sample-derived binaries: untrusted, never to be executed.
BINARY_ARTIFACT_TYPES = frozenset({
    "sample", "bins", "unpackpe", "unpack", "memdumps", "pcap",
    "pcapunified", "pcapsslinspection", "ida", "shoots", "cookbook",
})

DEFAULT_DOWNLOAD_TYPE = "irjson"
SUMMARY_REPORT_TYPE = "irjson"

# Numeric `code` of the API's `errors` array, mapped to a short label. The
# `message` text from the API stays the authoritative description.
ERROR_CODES = {
    2: "missing parameter",
    3: "invalid parameter",
    4: "invalid API key",
    5: "server offline",
    6: "internal server error",
    7: "permission denied",
}

INFO_FIELDS = (
    "webid", "analysisid", "submissionid", "status", "time", "duration",
    "filename", "scriptname", "md5", "sha1", "sha256", "detection", "score",
    "threatname", "classification", "comments", "tags", "systems", "runs",
    "encrypted", "reportid", "yara", "sigma", "snort",
)

_FILENAME_RE = re.compile(r"filename\*?=(?:UTF-8''|\")?([^\";]+)")
_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")
_WEBID_RE = re.compile(r"^[0-9]+$")


# ---------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------

# Error raised by the client: API error, HTTP failure or configuration.
class JoeSandboxError(RuntimeError):

    def __init__(self, message, code=None, http_status=None):
        super().__init__(message)
        self.message = message
        self.code = code
        self.http_status = http_status

    def __str__(self):
        details = []
        if self.code is not None:
            label = ERROR_CODES.get(self.code, "api error")
            details.append(f"api_code={self.code} ({label})")
        if self.http_status is not None:
            details.append(f"http_status={self.http_status}")
        if details:
            return f"{self.message} ({', '.join(details)})"
        return self.message


# Missing API key, Terms and Conditions not accepted, bad path.
class ConfigurationError(JoeSandboxError):
    pass


def error_from_payload(payload, http_status=None):
    errors = payload.get("errors") or []
    if not isinstance(errors, list) or not errors:
        return JoeSandboxError(
            "Joe Sandbox returned an unrecognised error response",
            http_status=http_status,
        )
    first = errors[0] if isinstance(errors[0], dict) else {}
    code = first.get("code")
    message = first.get("message") or "Joe Sandbox returned an error"
    if len(errors) > 1:
        message = "; ".join(
            str(e.get("message", e)) if isinstance(e, dict) else str(e)
            for e in errors
        )
    return JoeSandboxError(
        message,
        code=code if isinstance(code, int) else None,
        http_status=http_status,
    )


# ---------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------

def env_bool(name, default):
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name, default):
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def safe_filename(name, fallback):
    cleaned = _UNSAFE_FILENAME_RE.sub("_", Path(name).name).strip("._")
    return cleaned or fallback


def filename_from_headers(headers, webid, resource_type):
    disposition = headers.get("content-disposition", "")
    match = _FILENAME_RE.search(disposition)
    fallback = f"{webid}_{resource_type}"
    if match:
        return safe_filename(match.group(1), fallback)
    return fallback


# ---------------------------------------------------------------------
# Joe Sandbox API
# ---------------------------------------------------------------------

# Synchronous wrapper over the Joe Sandbox Web API v2.
#
# Every endpoint is a POST carrying `apikey` as a form field. Successful
# JSON responses are wrapped in `{"data": ...}`; failures come back as
# `{"errors": [{"code": N, "message": "..."}]}` and raise JoeSandboxError.
class JoeSandboxClient:

    def __init__(
        self,
        api_key,
        api_url=DEFAULT_API_URL,
        accept_tac=False,
        verify_ssl=True,
        timeout=DEFAULT_TIMEOUT,
        chunked_threshold=25 * 1024 * 1024,
        chunk_size=10 * 1024 * 1024,
    ):
        self.api_key = api_key or ""
        self.api_url = (api_url or DEFAULT_API_URL).rstrip("/") + "/"
        self.accept_tac = accept_tac
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.chunked_threshold = chunked_threshold
        self.chunk_size = max(1, chunk_size)
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT
        self.session.verify = verify_ssl

    @classmethod
    def from_env(cls):
        return cls(
            api_key=os.getenv("JBX_API_KEY", ""),
            api_url=os.getenv("JBX_API_URL") or DEFAULT_API_URL,
            accept_tac=env_bool("JBX_ACCEPT_TAC", False),
            verify_ssl=env_bool("JBX_VERIFY_SSL", True),
            timeout=env_int("JBX_TIMEOUT", DEFAULT_TIMEOUT),
            chunked_threshold=env_int("JBX_CHUNKED_THRESHOLD", 25 * 1024 * 1024),
            chunk_size=env_int("JBX_CHUNK_SIZE", 10 * 1024 * 1024),
        )

    # -- plumbing -----------------------------------------------------

    def _require_api_key(self):
        if not self.api_key:
            raise ConfigurationError(
                "Missing JBX_API_KEY. Set it in secrets/cti-team.env "
                "(Joe Sandbox web interface, Account Settings)."
            )
        return self.api_key

    def _require_tac(self):
        if not self.accept_tac:
            raise ConfigurationError(
                "Submitting to Joe Sandbox requires accepting the Terms and "
                "Conditions (https://jbxcloud.joesecurity.org/resources/"
                "termsandconditions.pdf). Set JBX_ACCEPT_TAC=1 once you have "
                "read and accepted them."
            )

    def _form(self, data=None, need_key=True):
        form = {}
        if need_key:
            form["apikey"] = self._require_api_key()
        elif self.api_key:
            form["apikey"] = self.api_key
        for key, value in (data or {}).items():
            if value is not None:
                form[key] = value
        return form

    def _post(self, path, data=None, files=None, need_key=True, stream=False):
        try:
            return self.session.post(
                self.api_url + path,
                data=self._form(data, need_key),
                files=files or None,
                timeout=self.timeout,
                stream=stream,
            )
        except requests.RequestException as exc:
            raise JoeSandboxError(f"HTTP request to {path} failed: {exc}") from exc

    @staticmethod
    def _parse_json(response):
        try:
            payload = response.json()
        except ValueError as exc:
            raise JoeSandboxError(
                "Expected JSON from Joe Sandbox but got "
                f"{response.headers.get('content-type')!r}: "
                f"{response.text[:300]!r}",
                http_status=response.status_code,
            ) from exc

        if isinstance(payload, dict):
            if payload.get("errors"):
                raise error_from_payload(payload, http_status=response.status_code)
            if "data" in payload:
                return payload["data"]

        if response.status_code >= 400:
            raise JoeSandboxError(
                f"Joe Sandbox returned HTTP {response.status_code}",
                http_status=response.status_code,
            )
        return payload

    # POST to `path` and return the unwrapped `data` field.
    def post_json(self, path, data=None, files=None, need_key=True):
        return self._parse_json(self._post(path, data, files, need_key))

    # -- server and account --------------------------------------------

    def server_online(self):
        return self.post_json("v2/server/online")

    def server_info(self):
        return self.post_json("v2/server/info")

    def server_systems(self):
        return self.post_json("v2/server/systems")

    def server_lia_countries(self):
        return self.post_json("v2/server/lia_countries")

    def server_languages_and_locales(self):
        return self.post_json("v2/server/languages_and_locales")

    def account_info(self):
        return self.post_json("v2/account/info")

    # -- analyses ------------------------------------------------------

    def analysis_list(self, pagination_next=None):
        data = {"pagination": "1"}
        if pagination_next is not None:
            data["pagination_next"] = str(pagination_next)
        return self.post_json("v2/analysis/list", data)

    def analysis_info(self, webid):
        return self.post_json("v2/analysis/info", {"webid": str(webid)})

    def analysis_search(self, query):
        return self.post_json("v2/analysis/search", {"q": query})

    def analysis_delete(self, webid):
        return self.post_json("v2/analysis/delete", {"webid": str(webid)})

    # -- submissions ---------------------------------------------------

    def submission_list(self, pagination_next=None, include_shared=None):
        data = {"pagination": "1"}
        if pagination_next is not None:
            data["pagination_next"] = str(pagination_next)
        if include_shared is not None:
            data["include-shared"] = "1" if include_shared else "0"
        return self.post_json("v2/submission/list", data)

    def submission_info(self, submission_id):
        return self.post_json(
            "v2/submission/info", {"submission_id": str(submission_id)}
        )

    def submission_delete(self, submission_id):
        return self.post_json(
            "v2/submission/delete", {"submission_id": str(submission_id)}
        )

    # Submission methods: library only, not wired to the CLI (RULE 0).

    # Analyse a URL by browsing to it inside the sandbox.
    def submit_url(self, url, params=None):
        return self._submit({"url": url}, params)

    # Download a file from `url` on the server side, then analyse it.
    def submit_sample_url(self, url, params=None):
        return self._submit({"sample-url": url}, params)

    def submit_file(self, path, params=None, cookbook=None):
        sample_path = Path(path).expanduser()
        if not sample_path.is_file():
            raise ConfigurationError(f"Sample file not found: {sample_path}")
        size = sample_path.stat().st_size
        if size == 0:
            raise ConfigurationError(f"Sample file is empty: {sample_path}")

        cookbook_path = Path(cookbook).expanduser() if cookbook else None
        if cookbook_path is not None and not cookbook_path.is_file():
            raise ConfigurationError(f"Cookbook file not found: {cookbook_path}")

        if self.chunked_threshold and size > self.chunked_threshold:
            return self._submit_chunked(sample_path, size, params, cookbook_path)

        files = {
            "sample": (sample_path.name, sample_path.read_bytes(),
                       "application/octet-stream"),
        }
        if cookbook_path is not None:
            files["cookbook"] = (cookbook_path.name, cookbook_path.read_bytes(),
                                 "application/octet-stream")
        return self._submit({}, params, files=files)

    # Run a cookbook on its own, without an accompanying sample.
    def submit_cookbook(self, cookbook, params=None):
        cookbook_path = Path(cookbook).expanduser()
        if not cookbook_path.is_file():
            raise ConfigurationError(f"Cookbook file not found: {cookbook_path}")
        files = {
            "cookbook": (cookbook_path.name, cookbook_path.read_bytes(),
                         "application/octet-stream"),
        }
        return self._submit({}, params, files=files)

    def _submit(self, data, params, files=None):
        self._require_tac()
        body = {"accept-tac": "1", **(params or {}), **data}
        return self.post_json("v2/submission/new", body, files=files)

    # Upload a large sample through v2/submission/chunked-sample.
    def _submit_chunked(self, sample_path, size, params, cookbook_path):
        self._require_tac()
        body = {
            "accept-tac": "1",
            **(params or {}),
            "chunked-sample": sample_path.name,
        }
        files = None
        if cookbook_path is not None:
            files = {
                "cookbook": (cookbook_path.name, cookbook_path.read_bytes(),
                             "application/octet-stream"),
            }

        result = self.post_json("v2/submission/new", body, files=files)
        submission_id = extract_submission_id(result)
        if submission_id is None:
            raise JoeSandboxError(
                "Joe Sandbox did not return a submission_id for the chunked "
                f"upload; response was {json.dumps(result)[:500]}"
            )

        chunk_count = math.ceil(size / self.chunk_size)
        with sample_path.open("rb") as handle:
            for index in range(1, chunk_count + 1):
                chunk = handle.read(self.chunk_size)
                if not chunk:
                    break
                self.post_json(
                    "v2/submission/chunked-sample",
                    {
                        "submission_id": str(submission_id),
                        "file-size": str(size),
                        "chunk-size": str(self.chunk_size),
                        "chunk-count": str(chunk_count),
                        "current-chunk-index": str(index),
                        "current-chunk-size": str(len(chunk)),
                    },
                    files={"chunk": (sample_path.name, chunk,
                                     "application/octet-stream")},
                )
        return result

    # -- download ------------------------------------------------------

    # Stream one resource of an analysis to `destination` (a directory).
    #
    # Returns a dict with the file name, path, size, SHA-256 and content type.
    def analysis_download(self, webid, resource_type, destination, run=None,
                          password=None):
        data = {"webid": str(webid), "type": resource_type}
        if run is not None:
            data["run"] = str(run)
        if password:
            data["password"] = password

        response = self._post("v2/analysis/download", data, stream=True)
        try:
            content_type = response.headers.get("content-type", "")

            # Errors arrive as JSON even for binary resource types. A JSON
            # body for a textual type is the payload itself (or an error).
            if "application/json" in content_type or response.status_code >= 400:
                parsed = self._parse_json(response)
                if resource_type not in TEXTUAL_DOWNLOAD_TYPES:
                    raise JoeSandboxError(
                        f"Joe Sandbox returned JSON instead of {resource_type!r}: "
                        f"{json.dumps(parsed)[:300]}",
                        http_status=response.status_code,
                    )
                payload = json.dumps(parsed, indent=2).encode()
                filename = f"{webid}_{resource_type}.json"
                return write_payload(payload, destination, filename, content_type)

            filename = filename_from_headers(response.headers, webid, resource_type)
            target = Path(destination) / filename
            target.parent.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256()
            written = 0
            with target.open("wb") as handle:
                for chunk in response.iter_content(256 * 1024):
                    handle.write(chunk)
                    digest.update(chunk)
                    written += len(chunk)
            return {
                "filename": target.name,
                "path": str(target),
                "size": written,
                "sha256": digest.hexdigest(),
                "content_type": content_type or None,
            }
        finally:
            response.close()


def write_payload(payload, destination, filename, content_type):
    target = Path(destination) / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(payload)
    return {
        "filename": target.name,
        "path": str(target),
        "size": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "content_type": content_type or None,
    }


def extract_submission_id(result):
    if isinstance(result, dict):
        for key in ("submission_id", "submissionid", "id"):
            if result.get(key) is not None:
                return str(result[key])
        nested = result.get("submission")
        if isinstance(nested, dict):
            return extract_submission_id(nested)
    return None


# ---------------------------------------------------------------------
# Report digest (structural, not schema-bound: fields are looked up by
# name anywhere in the document; what is not found is omitted, never guessed)
# ---------------------------------------------------------------------

_SIGNATURE_CONTAINERS = ("signaturedetections", "signatures", "signatureinfos")
_SIGNATURE_TEXT_KEYS = ("description", "name", "desc", "detail")
_SIGNATURE_IMPACT_KEYS = ("impact", "score", "severity")
_NETWORK_CONTAINERS = ("contacted", "network", "hostsandports")
_IOC_KEYS = {
    "ips": ("ips", "ip", "hosts"),
    "domains": ("domains", "domain", "dns"),
    "urls": ("urls", "url"),
}


def _walk(obj):
    queue = deque([(None, obj)])
    while queue:
        key, value = queue.popleft()
        yield key, value
        if isinstance(value, dict):
            queue.extend(value.items())
        elif isinstance(value, list):
            queue.extend((key, item) for item in value)


def _find(obj, names):
    wanted = {name.lower() for name in names}
    for key, value in _walk(obj):
        if key is not None and key.lower() in wanted and value not in (None, "", [], {}):
            return value
    return None


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        if len(value) == 1:
            inner = next(iter(value.values()))
            if isinstance(inner, list):
                return inner
        return [value]
    return [value]


def _flatten_strings(value, limit):
    out = []
    seen = set()
    for _key, node in _walk(value):
        if isinstance(node, (str, int, float)) and not isinstance(node, bool):
            text = str(node).strip()
            if text and text not in seen:
                seen.add(text)
                out.append(text)
                if len(out) >= limit:
                    break
    return out


def summarize_info(info):
    if not isinstance(info, dict):
        return {"raw": info}
    return {f: info[f] for f in INFO_FIELDS if info.get(f) not in (None, "")}


def extract_signatures(report, limit=40):
    container = _find(report, _SIGNATURE_CONTAINERS)
    pending = deque(_as_list(container))
    signatures = []
    budget = 20 * limit
    while pending and budget > 0:
        budget -= 1
        entry = pending.popleft()
        if not isinstance(entry, dict):
            text = str(entry).strip()
            if text:
                signatures.append({"description": text})
            continue
        description = next(
            (str(entry[k]).strip() for k in _SIGNATURE_TEXT_KEYS
             if isinstance(entry.get(k), (str, int, float))),
            None,
        )
        if not description:
            for value in entry.values():
                pending.extend(i for i in _as_list(value) if isinstance(i, dict))
            continue
        signature = {"description": description}
        for key in _SIGNATURE_IMPACT_KEYS:
            if entry.get(key) not in (None, ""):
                signature[key] = entry[key]
                break
        for key in ("id", "sid", "reason", "mitreattack"):
            if entry.get(key) not in (None, ""):
                signature[key] = entry[key]
        signatures.append(signature)

    def sort_key(sig):
        for key in _SIGNATURE_IMPACT_KEYS:
            try:
                return -float(sig.get(key))
            except (TypeError, ValueError):
                continue
        return 0.0

    signatures.sort(key=sort_key)
    return signatures[:limit]


def extract_iocs(report, limit=50):
    scope = _find(report, _NETWORK_CONTAINERS) or report
    iocs = {}
    for label, names in _IOC_KEYS.items():
        found = _flatten_strings(_find(scope, names), limit)
        if found:
            iocs[label] = found
    return iocs


def summarize_report(info, report=None, signature_limit=40, ioc_limit=50):
    summary = {"analysis": summarize_info(info)}
    if report is None:
        return summary
    signatures = extract_signatures(report, signature_limit)
    if signatures:
        summary["signatures"] = signatures
        summary["signature_count"] = len(signatures)
    iocs = extract_iocs(report, ioc_limit)
    if iocs:
        summary["iocs"] = iocs
    if not signatures and not iocs:
        summary["note"] = (
            "No signatures or network IOCs could be extracted from the report. "
            "Download the raw report with --download to inspect it."
        )
    return summary


# ---------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------

def save_report(result, query_type, indicator, output_dir):
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    safe_indicator = re.sub(r"[^A-Za-z0-9_.-]+", "_", indicator)[:80]
    report_path = destination / f"joesandbox_{query_type}_{safe_indicator}_{timestamp}.json"
    report = {
        "source": "Joe Sandbox",
        "timestamp": datetime.now(UTC).isoformat(),
        "type": query_type,
        "indicator": indicator,
        "results": result,
    }
    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)
    print(f"[+] Report saved: {report_path}")


def print_analysis_line(item):
    if not isinstance(item, dict):
        print(f"    {item}")
        return
    fields = ("webid", "type", "detection", "score", "filename", "size", "sha256", "time", "error")
    parts = [f"{f}={item[f]}" for f in fields if item.get(f) not in (None, "")]
    print("    " + "  ".join(parts) if parts else f"    {item}")


def print_stats(query_type, result):
    if isinstance(result, list):
        print(f"[+] Records returned: {len(result)}")
        for item in result[:20]:
            print_analysis_line(item)
        if len(result) > 20:
            print(f"    ... {len(result) - 20} more in the saved report")
    elif isinstance(result, dict):
        if query_type in ("info", "summary"):
            digest = result.get("analysis", result) if query_type == "summary" else summarize_info(result)
            print("[+] Analysis:")
            for key, value in digest.items():
                if key in ("systems", "runs", "yara", "sigma", "snort"):
                    continue
                print(f"    {key}: {value}")
            if query_type == "summary":
                print(f"[+] Signatures extracted: {result.get('signature_count', 0)}")
                iocs = result.get("iocs", {})
                for label, values in iocs.items():
                    print(f"[+] {label}: {len(values)}")
                if result.get("note"):
                    print(f"[!] {result['note']}")
        else:
            for key, value in result.items():
                if isinstance(value, (str, int, float, bool)) or value is None:
                    print(f"    {key}: {value}")
                else:
                    print(f"    {key}: {json.dumps(value)[:200]}")
    else:
        print(f"[+] Result: {result}")


# ---------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------

def check_webid(parser, value, label):
    if not _WEBID_RE.fullmatch(str(value)):
        parser.error(f"{label} must be a numeric Joe Sandbox webid")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Joe Sandbox analysis lookup and report/artifact download tool "
                    "(read-only: no submission)",
    )

    query_group = parser.add_mutually_exclusive_group(required=True)
    query_group.add_argument(
        "--online", action="store_true",
        help="Check that the Joe Sandbox server is online",
    )
    query_group.add_argument(
        "--server-info", action="store_true",
        help="Server information (version, systems, quota)",
    )
    query_group.add_argument(
        "--systems", action="store_true",
        help="List the analysis systems the server offers",
    )
    query_group.add_argument(
        "--account", action="store_true",
        help="Account information (type, quota)",
    )
    query_group.add_argument(
        "--search", metavar="QUERY",
        help="Search analyses by hash, filename, URL, threat name or comment",
    )
    query_group.add_argument(
        "--list", action="store_true",
        help="List the account's analyses (one page; use --next for the next one)",
    )
    query_group.add_argument(
        "--info", metavar="WEBID",
        help="Metadata of one analysis (verdict, score, hashes, systems, runs)",
    )
    query_group.add_argument(
        "--summary", metavar="WEBID",
        help=f"Digest of one analysis: metadata plus the signatures and network "
             f"IOCs of its {SUMMARY_REPORT_TYPE} report (downloaded to the data directory)",
    )
    query_group.add_argument(
        "--download", metavar="WEBID",
        help="Download one or more resources of an analysis (see --type)",
    )
    query_group.add_argument(
        "--submissions", action="store_true",
        help="List the account's submissions (one page; use --next for the next one)",
    )
    query_group.add_argument(
        "--submission-info", metavar="SUBMISSION_ID",
        help="Status of a submission and the webids of its analyses",
    )

    parser.add_argument(
        "--type", dest="types", action="append", metavar="TYPE",
        help=f"Resource type for --download, repeatable (default: {DEFAULT_DOWNLOAD_TYPE}). "
             f"Known: {', '.join(DOWNLOAD_TYPES)}",
    )
    parser.add_argument(
        "--run", type=int, metavar="N",
        help="Run index for --download when the analysis has several runs",
    )
    parser.add_argument(
        "--password", metavar="PASSWORD",
        help="Password of an encrypted analysis for --download",
    )
    parser.add_argument(
        "--next", dest="pagination_next", metavar="CURSOR",
        help="Pagination cursor for --list and --submissions",
    )
    parser.add_argument(
        "--include-shared", action="store_true",
        help="Include submissions shared with the account (--submissions)",
    )
    parser.add_argument(
        "--output", default="/tmp",
        help="JSON report directory (default: /tmp)",
    )
    parser.add_argument(
        "--data-dir", default=None,
        help="Download destination; files go to <data-dir>/<webid>/ "
             "(default: JBX_DOWNLOAD_DIR, else the --output folder)",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="Print the raw result as JSON on stdout as well",
    )

    args = parser.parse_args()

    for value, label in ((args.info, "--info"), (args.summary, "--summary"),
                         (args.download, "--download")):
        if value is not None:
            check_webid(parser, value, label)

    if args.types and not args.download:
        parser.error("--type only applies to --download")
    if args.types:
        unknown = [t for t in args.types if t not in DOWNLOAD_TYPES]
        if unknown:
            print(f"[!] Resource type(s) not in the known list, sent as is: "
                  f"{', '.join(unknown)}", file=sys.stderr)
    elif args.download:
        args.types = [DEFAULT_DOWNLOAD_TYPE]

    return args


# Where a download goes: --data-dir, else JBX_DOWNLOAD_DIR, else the --output folder. Never beside this code.
def download_folder(args):
    return args.data_dir or os.getenv("JBX_DOWNLOAD_DIR") or args.output


def run_download(client, webid, types, data_dir, run=None, password=None):
    destination = Path(data_dir) / str(webid)
    results = []
    for resource_type in types:
        print(f"[*] Downloading {resource_type} of analysis {webid} ...")
        try:
            result = client.analysis_download(
                webid, resource_type, destination, run=run, password=password
            )
        except JoeSandboxError as exc:
            print(f"[!] {resource_type}: {exc}")
            results.append({"type": resource_type, "error": str(exc)})
            continue
        result["type"] = resource_type
        results.append(result)
        print(f"[+] Saved: {result['path']}")
        print(f"    size: {result['size']}  sha256: {result['sha256']}")
        if resource_type in BINARY_ARTIFACT_TYPES:
            print("    untrusted sample-derived artifact: never execute or open it "
                  "in anything that runs content")
    return results


def main():
    load_dotenv(Path(__file__).resolve().parent / ".env")
    args = parse_args()
    client = JoeSandboxClient.from_env()

    try:
        if args.online:
            query_type, indicator = "online", "server"
            result = client.server_online()
        elif args.server_info:
            query_type, indicator = "server-info", "server"
            result = client.server_info()
        elif args.systems:
            query_type, indicator = "systems", "server"
            result = client.server_systems()
        elif args.account:
            query_type, indicator = "account", "account"
            result = client.account_info()
        elif args.search:
            query_type, indicator = "search", args.search
            result = client.analysis_search(args.search)
        elif args.list:
            query_type, indicator = "list", args.pagination_next or "first"
            result = client.analysis_list(args.pagination_next)
        elif args.info:
            query_type, indicator = "info", args.info
            result = client.analysis_info(args.info)
        elif args.summary:
            query_type, indicator = "summary", args.summary
            info = client.analysis_info(args.summary)
            downloads = run_download(
                client, args.summary, [SUMMARY_REPORT_TYPE], download_folder(args),
                run=args.run, password=args.password,
            )
            report = None
            if downloads and "path" in downloads[0]:
                with open(downloads[0]["path"], encoding="utf-8",
                          errors="replace") as file:
                    try:
                        report = json.load(file)
                    except ValueError:
                        print("[!] The downloaded report is not JSON; "
                              "digest limited to the analysis metadata")
            result = summarize_report(info, report)
            result["downloads"] = downloads
        elif args.download:
            query_type, indicator = "download", args.download
            result = run_download(
                client, args.download, args.types, download_folder(args),
                run=args.run, password=args.password,
            )
        elif args.submissions:
            query_type, indicator = "submissions", args.pagination_next or "first"
            result = client.submission_list(
                args.pagination_next,
                include_shared=True if args.include_shared else None,
            )
        else:
            query_type, indicator = "submission-info", args.submission_info
            result = client.submission_info(args.submission_info)

        print_stats(query_type, result)
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        save_report(result, query_type, indicator, args.output)

    except JoeSandboxError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        sys.exit(1)
    except OSError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
