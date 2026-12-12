"""
Thin async client for the MWDB REST API.

Only the endpoints the MCP server needs are wrapped. Everything goes through
``request()`` so authentication, error shaping and timeouts are handled once.
"""

from __future__ import annotations

import os
from typing import Any

import httpx

DEFAULT_TIMEOUT = 60.0


class MWDBError(RuntimeError):
    """An MWDB API call failed. The message is safe to show to the user."""


def normalize_base_url(url: str) -> str:
    """
    Accept either the UI root or the API root and always return the API root.

    ``https://mwdb.example.com`` and ``https://mwdb.example.com/api/`` both
    become ``https://mwdb.example.com/api``.
    """
    url = url.rstrip("/")
    if not url.endswith("/api"):
        url += "/api"
    return url


class MWDBClient:
    """Authenticated async client for a single MWDB instance."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        verify_ssl: bool = True,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self.base_url = normalize_base_url(base_url)
        self._api_key = api_key
        self._verify_ssl = verify_ssl
        self._timeout = timeout
        self._client: httpx.AsyncClient | None = None

    @classmethod
    def from_env(cls) -> MWDBClient:
        """
        Build a client from the environment.

        MWDB_URL      base URL of the instance (required: no public default, so a sample is
                      never uploaded to a public MWDB by mistake)
        MWDB_API_KEY  API key from the MWDB profile page (required)
        MWDB_VERIFY_SSL  set to 0/false to skip TLS verification (self-signed setups)
        MWDB_TIMEOUT  per-request timeout in seconds
        """
        api_key = os.environ.get("MWDB_API_KEY", "").strip()
        if not api_key:
            raise MWDBError(
                "MWDB_API_KEY is not set. Create an API key in MWDB under "
                "Profile -> API keys and put it in the MCP server environment."
            )
        base_url = os.environ.get("MWDB_URL", "").strip()
        if not base_url:
            raise MWDBError(
                "MWDB_URL is not set. Set it to the lab instance, for example "
                "http://127.0.0.1:8081/api."
            )
        verify = os.environ.get("MWDB_VERIFY_SSL", "1").strip().lower()
        try:
            timeout = float(os.environ.get("MWDB_TIMEOUT", DEFAULT_TIMEOUT))
        except ValueError:
            timeout = DEFAULT_TIMEOUT

        return cls(
            base_url=base_url,
            api_key=api_key,
            verify_ssl=verify not in ("0", "false", "no"),
            timeout=timeout,
        )

    @property
    def ui_url(self) -> str:
        """Base URL of the web interface, for building human-clickable links."""
        return self.base_url[: -len("/api")]

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                headers={"Authorization": f"Bearer {self._api_key}"},
                verify=self._verify_ssl,
                timeout=self._timeout,
                follow_redirects=True,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        """Perform a request and turn transport/HTTP failures into MWDBError."""
        try:
            response = await self._get_client().request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise MWDBError(f"Could not reach MWDB at {self.base_url}: {exc}") from exc

        if response.is_success:
            return response

        raise MWDBError(
            f"MWDB returned {response.status_code} for {method} {path}: "
            f"{_error_message(response)}"
        )

    async def get_json(self, path: str, **kwargs: Any) -> Any:
        return (await self.request("GET", path, **kwargs)).json()

    async def post_json(self, path: str, **kwargs: Any) -> Any:
        return (await self.request("POST", path, **kwargs)).json()

    async def put_json(self, path: str, **kwargs: Any) -> Any:
        return (await self.request("PUT", path, **kwargs)).json()


def _error_message(response: httpx.Response) -> str:
    """Pull the human-readable part out of an MWDB error response."""
    try:
        payload = response.json()
    except ValueError:
        return response.text[:500] or response.reason_phrase

    if isinstance(payload, dict):
        for key in ("message", "error", "description"):
            value = payload.get(key)
            if isinstance(value, str) and value:
                return value
        # Marshmallow validation errors arrive as {"errors": {"field": [...]}}
        errors = payload.get("errors")
        if errors:
            return str(errors)[:500]
    return str(payload)[:500]
