"""
MWDB MCP server.

Exposes the MWDB REST API to an MCP client (Claude Desktop, Claude Code, ...)
so a sample can be uploaded, its Karton analysis followed, and the extracted
configuration read back without leaving the conversation.

Transport is stdio, which is what Claude Desktop launches.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import pathlib
import re
import time
import zipfile
from typing import Any

from mcp.server import MCPServer

from .client import MWDBClient, MWDBError

mcp = MCPServer(
    name="mwdb",
    instructions=(
        "Tools for MWDB, a malware repository. Use them to upload samples, follow "
        "their Karton analysis, and read the configurations extracted from them.\n\n"
        "Typical triage flow: mwdb_upload_sample (or mwdb_get_sample if the hash is "
        "already known) -> mwdb_wait_for_analysis -> mwdb_get_extracted_configs.\n\n"
        "Identifiers are SHA256/SHA512/SHA1/MD5 hashes; SHA256 is preferred. "
        "mwdb_search takes MWDB's Lucene-like query syntax, e.g. "
        'tag:amadey, file.name:*.dll, upload_time:[2026-01-01 TO *].'
    ),
)

# One client for the process lifetime; built on first use so that a missing
# API key surfaces as a readable tool error instead of a server that won't start.
_client: MWDBClient | None = None


def _get_client() -> MWDBClient:
    global _client
    if _client is None:
        _client = MWDBClient.from_env()
    return _client


# --------------------------------------------------------------------------
# Response shaping
#
# MWDB objects are verbose and the full payloads would crowd the model's
# context, so responses are trimmed to the fields an analyst reasons about.
# --------------------------------------------------------------------------


def _tag_names(obj: dict[str, Any]) -> list[str]:
    return [t["tag"] for t in obj.get("tags") or [] if isinstance(t, dict) and "tag" in t]


def _object_ref(obj: dict[str, Any]) -> dict[str, Any]:
    """Compact reference to a related object (parent/child)."""
    return {
        "id": obj.get("id"),
        "type": obj.get("type"),
        "tags": _tag_names(obj),
    }


def _sample_summary(obj: dict[str, Any], ui_url: str) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "id": obj.get("id"),
        "type": obj.get("type"),
        "file_name": obj.get("file_name"),
        "alt_names": obj.get("alt_names"),
        "file_size": obj.get("file_size"),
        "file_type": obj.get("file_type"),
        "md5": obj.get("md5"),
        "sha1": obj.get("sha1"),
        "sha256": obj.get("sha256"),
        "sha512": obj.get("sha512"),
        "crc32": obj.get("crc32"),
        "ssdeep": obj.get("ssdeep"),
        "upload_time": obj.get("upload_time"),
        "tags": _tag_names(obj),
        "attributes": obj.get("attributes"),
        "url": f"{ui_url}/file/{obj.get('id')}",
    }
    if obj.get("parents") is not None:
        summary["parents"] = [_object_ref(p) for p in obj["parents"]]
    if obj.get("children") is not None:
        summary["children"] = [_object_ref(c) for c in obj["children"]]

    latest_config = obj.get("latest_config")
    if latest_config:
        summary["latest_config"] = {
            "id": latest_config.get("id"),
            "family": latest_config.get("family"),
            "config_type": latest_config.get("config_type"),
            "cfg": latest_config.get("cfg"),
        }
    return {k: v for k, v in summary.items() if v is not None}


def _config_summary(obj: dict[str, Any], ui_url: str) -> dict[str, Any]:
    return {
        "id": obj.get("id"),
        "family": obj.get("family"),
        "config_type": obj.get("config_type"),
        "cfg": obj.get("cfg"),
        "tags": _tag_names(obj),
        "upload_time": obj.get("upload_time"),
        "url": f"{ui_url}/config/{obj.get('id')}",
    }


# --------------------------------------------------------------------------
# Tools
# --------------------------------------------------------------------------


@mcp.tool()
async def mwdb_server_info() -> dict[str, Any]:
    """
    Check connectivity and report which MWDB instance and account are in use.

    Run this first when a tool call fails — it distinguishes a bad URL from a
    bad API key, and reports the capabilities the account has (uploading and
    re-analysis are separate permissions).
    """
    client = _get_client()
    info = await client.get_json("/server")
    result: dict[str, Any] = {
        "url": client.ui_url,
        "server_version": info.get("server_version"),
        "instance_name": info.get("instance_name"),
    }
    try:
        identity = await client.get_json("/auth/validate")
        result["authenticated_as"] = identity.get("login")
        result["capabilities"] = identity.get("capabilities")
        result["groups"] = identity.get("groups")
    except MWDBError as exc:
        result["authentication_error"] = str(exc)
    return result


# The bytes of a sample stored in the lab workspace as samples/<sha256>.zip (password `infected`),
# read in memory and checked against the hash that names them. Nothing is written to disk.
def _stored_sample(sha256: str) -> bytes:
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise MWDBError("stored_sha256 must be the 64 lowercase hexadecimal characters of a SHA256.")
    home = os.environ.get("CTI_TEAM_HOME")
    if not home:
        raise MWDBError("stored_sha256 needs the workspace (CTI_TEAM_HOME is not set): pass file_path.")
    archive = pathlib.Path(home) / "samples" / f"{sha256}.zip"
    if not archive.is_file():
        raise MWDBError(f"No stored sample {sha256[:12]}... in this workspace (cti-team sample add).")
    try:
        with zipfile.ZipFile(archive) as handle:
            content = handle.read(sha256, pwd=b"infected")
    except (KeyError, RuntimeError, zipfile.BadZipFile) as exc:
        raise MWDBError(f"{archive.name} could not be read: {exc}") from exc
    if hashlib.sha256(content).hexdigest() != sha256:
        raise MWDBError(f"{archive.name} does not hold the content its name says: not uploaded.")
    return content


@mcp.tool()
async def mwdb_upload_sample(
    file_path: str | None = None,
    content_base64: str | None = None,
    file_name: str | None = None,
    stored_sha256: str | None = None,
    tags: list[str] | None = None,
    attributes: dict[str, str] | None = None,
    parent: str | None = None,
    share_with: str = "*",
    share_3rd_party: bool = True,
) -> dict[str, Any]:
    """
    Upload a sample to MWDB, which queues it for Karton analysis.

    Provide exactly one of: stored_sha256 (a sample stored in the lab workspace,
    the usual way), file_path (a path on the machine running this server), or
    content_base64 together with file_name.

    Uploading an object that already exists is not an error: MWDB returns the
    existing object, so the same hash can safely be uploaded twice.

    Args:
        stored_sha256: SHA256 of a sample stored in the workspace as
            samples/<sha256>.zip. It is uploaded under its SHA256 as file name.
        file_path: Path to the file to upload.
        content_base64: Base64-encoded file content, as an alternative to file_path.
        file_name: Name to store the sample under. Required with content_base64,
            defaults to the basename of file_path otherwise.
        tags: Tags to attach on upload, e.g. ["feed:internal", "amadey"].
        attributes: Attribute key/value pairs. The keys must already be defined
            in MWDB and the account must be allowed to set them.
        parent: Identifier of an existing object to attach this upload to as a child.
        share_with: Group to share the upload with. "*" means all groups the
            account belongs to; pass a group name to restrict it, or the account's
            own login to keep it private.
        share_3rd_party: Whether the sample may be shared with third parties.
    """
    if sum(value is not None for value in (file_path, content_base64, stored_sha256)) != 1:
        raise MWDBError("Pass exactly one of stored_sha256, file_path or content_base64.")

    if stored_sha256 is not None:
        content = _stored_sample(stored_sha256)
        name = file_name or stored_sha256
    elif file_path is not None:
        path = pathlib.Path(file_path).expanduser()
        if not path.is_file():
            raise MWDBError(f"No such file: {path}")
        content = path.read_bytes()
        name = file_name or path.name
    else:
        try:
            content = base64.b64decode(content_base64 or "", validate=True)
        except (ValueError, TypeError) as exc:
            raise MWDBError(f"content_base64 is not valid base64: {exc}") from exc
        if not file_name:
            raise MWDBError("file_name is required when uploading content_base64.")
        name = file_name

    if not content:
        raise MWDBError("Refusing to upload an empty file; MWDB rejects those.")

    options: dict[str, Any] = {
        "upload_as": share_with,
        "share_3rd_party": share_3rd_party,
    }
    if parent:
        options["parent"] = parent
    if tags:
        options["tags"] = [{"tag": tag} for tag in tags]
    if attributes:
        options["attributes"] = [
            {"key": key, "value": value} for key, value in attributes.items()
        ]

    client = _get_client()
    uploaded = await client.post_json(
        "/file",
        files={"file": (name, content, "application/octet-stream")},
        data={"options": json.dumps(options)},
    )
    result = _sample_summary(uploaded, client.ui_url)
    result["next_step"] = (
        "Analysis has been queued. Call mwdb_wait_for_analysis with this id, then "
        "mwdb_get_extracted_configs to read what the extractors produced."
    )
    return result


@mcp.tool()
async def mwdb_get_sample(identifier: str) -> dict[str, Any]:
    """
    Fetch a sample's metadata: hashes, file type, tags, attributes, relations
    and its most recent extracted configuration if one exists.

    Args:
        identifier: SHA256/SHA512/SHA1/MD5 hash of the sample.
    """
    client = _get_client()
    obj = await client.get_json(f"/file/{identifier}")
    return _sample_summary(obj, client.ui_url)


@mcp.tool()
async def mwdb_get_analysis_status(identifier: str) -> dict[str, Any]:
    """
    Report the Karton analysis status of an object.

    Status is "not_analyzed" (never submitted), "running" (at least one analysis
    in progress) or "finished". Each analysis lists the services still
    processing it, which is where to look when something is stuck.

    Args:
        identifier: Hash of the object.
    """
    client = _get_client()
    data = await client.get_json(f"/object/{identifier}/karton")
    return {
        "identifier": identifier,
        "status": data.get("status"),
        "analyses": [
            {
                "id": analysis.get("id"),
                "status": analysis.get("status"),
                "last_update": analysis.get("last_update"),
                "processing_in": analysis.get("processing_in"),
                "arguments": analysis.get("arguments"),
            }
            for analysis in data.get("analyses") or []
        ],
    }


@mcp.tool()
async def mwdb_wait_for_analysis(
    identifier: str,
    timeout_seconds: float = 180.0,
    poll_interval_seconds: float = 5.0,
) -> dict[str, Any]:
    """
    Poll an object's Karton status until analysis finishes or the timeout expires.

    Returns as soon as the status is "finished". A timeout is not an error — the
    returned status says where things got to, and the call can simply be
    repeated. "not_analyzed" also returns immediately, since nothing is running;
    use mwdb_reanalyze_sample to submit the object.

    Args:
        identifier: Hash of the object.
        timeout_seconds: How long to keep polling before giving up.
        poll_interval_seconds: Delay between status checks.
    """
    client = _get_client()
    deadline = time.monotonic() + max(timeout_seconds, 0.0)
    interval = max(poll_interval_seconds, 1.0)
    polls = 0

    while True:
        data = await client.get_json(f"/object/{identifier}/karton")
        status = data.get("status")
        polls += 1

        if status in ("finished", "not_analyzed"):
            break
        if time.monotonic() >= deadline:
            break
        await asyncio.sleep(min(interval, max(deadline - time.monotonic(), 0.0)))

    return {
        "identifier": identifier,
        "status": status,
        "timed_out": status == "running",
        "polls": polls,
        "processing_in": [
            analysis.get("processing_in")
            for analysis in data.get("analyses") or []
            if analysis.get("status") == "running"
        ],
    }


@mcp.tool()
async def mwdb_get_extracted_configs(identifier: str) -> dict[str, Any]:
    """
    Read the malware configurations the extractors produced for a sample.

    This is the payoff of an analysis run: C2 addresses, campaign identifiers,
    encryption keys and so on. Configurations are attached to the sample as
    child objects, so this walks the children and returns each config in full.

    An empty list means no extractor recognised the sample — check
    mwdb_get_analysis_status to tell "still running" from "nothing found".

    Args:
        identifier: Hash of the sample.
    """
    client = _get_client()
    sample = await client.get_json(f"/file/{identifier}")

    config_ids = [
        child["id"]
        for child in sample.get("children") or []
        if child.get("type") == "config" and child.get("id")
    ]
    # The children list is capped per type by the API, so make sure the config
    # advertised as "latest" is included even if it fell outside that window.
    latest = sample.get("latest_config") or {}
    if latest.get("id") and latest["id"] not in config_ids:
        config_ids.insert(0, latest["id"])

    configs = []
    errors = []
    for config_id in config_ids:
        try:
            configs.append(
                _config_summary(
                    await client.get_json(f"/config/{config_id}"), client.ui_url
                )
            )
        except MWDBError as exc:
            errors.append({"config_id": config_id, "error": str(exc)})

    result: dict[str, Any] = {
        "identifier": identifier,
        "sample_url": f"{client.ui_url}/file/{sample.get('id')}",
        "families": sorted({c["family"] for c in configs if c.get("family")}),
        "configs": configs,
    }
    if errors:
        result["errors"] = errors
    return result


@mcp.tool()
async def mwdb_get_config(identifier: str) -> dict[str, Any]:
    """
    Fetch a single configuration object by its own hash, including the samples
    it was extracted from (its parents).

    Args:
        identifier: Hash of the config object.
    """
    client = _get_client()
    obj = await client.get_json(f"/config/{identifier}")
    result = _config_summary(obj, client.ui_url)
    result["parents"] = [_object_ref(p) for p in obj.get("parents") or []]
    return result


@mcp.tool()
async def mwdb_search(
    query: str,
    object_type: str = "file",
    count: int = 10,
    older_than: str | None = None,
) -> dict[str, Any]:
    """
    Search MWDB with its Lucene-like query syntax, newest results first.

    Examples:
        tag:amadey AND upload_time:[2026-08-01 TO *]
        file.name:invoice*.exe
        config.cfg.c2:"1.2.3.4"   (search inside extracted configurations)

    Args:
        query: The query. An empty query lists the most recent objects.
        object_type: What to search: "file", "config", "blob" or "object" (any).
        count: Maximum number of results, capped by the server (usually 1000).
        older_than: Identifier of a previous result; returns the page of objects
            older than it. Use this to page through a large result set.
    """
    if object_type not in ("file", "config", "blob", "object"):
        raise MWDBError(
            f"object_type must be one of file, config, blob, object (got {object_type!r})."
        )

    client = _get_client()
    params: dict[str, Any] = {"count": count}
    if query:
        params["query"] = query
    if older_than:
        params["older_than"] = older_than

    data = await client.get_json(f"/{object_type}", params=params)
    envelope = {
        "file": "files",
        "config": "configs",
        "blob": "blobs",
        "object": "objects",
    }[object_type]
    results = data.get(envelope) or []

    return {
        "query": query,
        "object_type": object_type,
        "returned": len(results),
        "results": [
            {
                "id": obj.get("id"),
                "type": obj.get("type"),
                "file_name": obj.get("file_name"),
                "file_type": obj.get("file_type"),
                "family": obj.get("family"),
                "config_type": obj.get("config_type"),
                "upload_time": obj.get("upload_time"),
                "tags": _tag_names(obj),
            }
            for obj in results
        ],
        "next_page_older_than": results[-1].get("id") if results else None,
    }


@mcp.tool()
async def mwdb_count(query: str, object_type: str = "file") -> dict[str, Any]:
    """
    Count objects matching a query without fetching them.

    Args:
        query: Same syntax as mwdb_search.
        object_type: "file", "config", "blob" or "object".
    """
    if object_type not in ("file", "config", "blob", "object"):
        raise MWDBError(
            f"object_type must be one of file, config, blob, object (got {object_type!r})."
        )
    client = _get_client()
    data = await client.get_json(f"/{object_type}/count", params={"query": query})
    return {"query": query, "object_type": object_type, "count": data}


@mcp.tool()
async def mwdb_reanalyze_sample(
    identifier: str, arguments: dict[str, str] | None = None
) -> dict[str, Any]:
    """
    Resubmit an object to Karton, spawning a fresh analysis.

    Use this after deploying a new or fixed extractor, or on a sample whose
    status is "not_analyzed". Requires the karton_reanalyze capability on the
    account — mwdb_server_info reports whether it is granted.

    Args:
        identifier: Hash of the object.
        arguments: Optional Karton analysis arguments, passed through as-is.
    """
    client = _get_client()
    analysis = await client.post_json(
        f"/object/{identifier}/karton",
        json={"arguments": arguments or {}},
    )
    return {
        "identifier": identifier,
        "analysis_id": analysis.get("id"),
        "status": analysis.get("status"),
        "arguments": analysis.get("arguments"),
        "next_step": "Follow it with mwdb_wait_for_analysis.",
    }


@mcp.tool()
async def mwdb_download_sample(identifier: str, output_path: str) -> dict[str, Any]:
    """
    Download a sample's raw bytes to a local path.

    The file is written verbatim, so this writes live malware to disk on the
    machine running this server. Only use it when the file is genuinely needed
    locally, and write it somewhere inert.

    Args:
        identifier: Hash of the sample.
        output_path: Where to write the file. Must not already exist.
    """
    path = pathlib.Path(output_path).expanduser()
    if path.exists():
        raise MWDBError(f"Refusing to overwrite an existing path: {path}")
    if not path.parent.is_dir():
        raise MWDBError(f"Directory does not exist: {path.parent}")

    client = _get_client()
    response = await client.request("GET", f"/file/{identifier}/download")
    path.write_bytes(response.content)
    return {
        "identifier": identifier,
        "path": str(path),
        "bytes_written": len(response.content),
    }


@mcp.tool()
async def mwdb_add_tag(identifier: str, tag: str) -> dict[str, Any]:
    """
    Add a tag to an object.

    Args:
        identifier: Hash of the object.
        tag: Tag to add. MWDB convention is a "namespace:value" form such as
            "feed:internal", "runnable:win32:exe" or a bare family name.
    """
    client = _get_client()
    tags = await client.put_json(f"/object/{identifier}/tag", json={"tag": tag})
    return {
        "identifier": identifier,
        "tags": [t["tag"] for t in tags if isinstance(t, dict) and "tag" in t],
    }


@mcp.tool()
async def mwdb_add_comment(identifier: str, comment: str) -> dict[str, Any]:
    """
    Add a comment to an object — the usual place to record triage notes.

    Args:
        identifier: Hash of the object.
        comment: Comment text.
    """
    client = _get_client()
    created = await client.post_json(
        f"/object/{identifier}/comment", json={"comment": comment}
    )
    return {
        "identifier": identifier,
        "comment_id": created.get("id"),
        "author": created.get("author"),
        "timestamp": created.get("timestamp"),
    }


@mcp.tool()
async def mwdb_get_comments(identifier: str) -> dict[str, Any]:
    """
    Read an object's comments, oldest first.

    Args:
        identifier: Hash of the object.
    """
    client = _get_client()
    comments = await client.get_json(f"/object/{identifier}/comment")
    return {
        "identifier": identifier,
        "comments": [
            {
                "id": c.get("id"),
                "author": c.get("author"),
                "timestamp": c.get("timestamp"),
                "comment": c.get("comment"),
            }
            for c in comments
        ],
    }


# --------------------------------------------------------------------------
# Resources and prompts
# --------------------------------------------------------------------------


@mcp.resource("mwdb://sample/{identifier}")
async def sample_resource(identifier: str) -> str:
    """Sample metadata as JSON, for attaching a known hash as context."""
    client = _get_client()
    obj = await client.get_json(f"/file/{identifier}")
    return json.dumps(_sample_summary(obj, client.ui_url), indent=2)


@mcp.resource("mwdb://config/{identifier}")
async def config_resource(identifier: str) -> str:
    """Extracted configuration as JSON."""
    client = _get_client()
    obj = await client.get_json(f"/config/{identifier}")
    return json.dumps(_config_summary(obj, client.ui_url), indent=2)


@mcp.prompt()
def triage_sample(identifier: str) -> str:
    """Walk a sample through upload-to-configuration triage in MWDB."""
    return (
        f"Triage {identifier} in MWDB:\n"
        "1. Fetch its metadata and tags.\n"
        "2. Check the analysis status, and wait for it if it is still running.\n"
        "3. Read the extracted configurations.\n"
        "4. Summarise the family, the C2 infrastructure, and anything notable "
        "about how it persists or communicates. Say plainly which parts came "
        "from extracted config and which are your inference.\n"
        "5. Note whether related samples share the same configuration."
    )


def main() -> None:
    """Entry point for the stdio server."""
    # Claude Desktop treats stdout as the MCP channel, so anything that prints
    # for humans has to go to stderr. The SDK logs to stderr already.
    os.environ.setdefault("PYTHONUNBUFFERED", "1")
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
