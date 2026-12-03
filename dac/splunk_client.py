"""Minimal Splunk REST client for saved searches (standard library only)."""

from __future__ import annotations

import base64
import json
import ssl
import urllib.error
import urllib.request
from urllib.parse import quote, urlencode


class SplunkError(RuntimeError):
    pass


class SplunkSavedSearches:
    """Create, read, update and delete saved searches in one app namespace."""

    def __init__(
        self,
        base_url: str,
        app: str = "search",
        owner: str = "nobody",
        token: str | None = None,
        username: str | None = None,
        password: str | None = None,
        verify_tls: bool = True,
        timeout: float = 30,
    ):
        if token:
            self._auth = f"Bearer {token}"
        elif username and password:
            basic = base64.b64encode(f"{username}:{password}".encode()).decode()
            self._auth = f"Basic {basic}"
        else:
            raise ValueError("give a token, or a username and password")
        self.app = app
        self._collection = (
            f"{base_url.rstrip('/')}/servicesNS/{quote(owner, safe='')}"
            f"/{quote(app, safe='')}/saved/searches"
        )
        self._timeout = timeout
        self._ssl = ssl.create_default_context()
        if not verify_tls:  # self-signed lab instances only
            self._ssl.check_hostname = False
            self._ssl.verify_mode = ssl.CERT_NONE

    def _request(self, method: str, url: str, form: dict[str, str] | None = None) -> dict:
        data = (
            urlencode({**(form or {}), "output_mode": "json"}).encode()
            if form is not None
            else None
        )
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", self._auth)
        try:
            with urllib.request.urlopen(req, timeout=self._timeout, context=self._ssl) as resp:
                body = resp.read()
        except urllib.error.HTTPError as exc:
            raise SplunkError(f"{method} {url}: {exc.code} {_messages(exc.read())}") from None
        return json.loads(body) if body else {}

    def _item(self, name: str) -> str:
        return f"{self._collection}/{quote(name, safe='')}"

    def list(self, prefix: str) -> dict[str, dict]:
        """Saved searches in this app whose name starts with prefix: name -> settings."""
        query = urlencode({"output_mode": "json", "count": "0"})
        result = self._request("GET", f"{self._collection}?{query}")
        return {
            entry["name"]: entry.get("content", {})
            for entry in result.get("entry", [])
            if entry["name"].startswith(prefix) and entry.get("acl", {}).get("app") == self.app
        }

    def create(self, name: str, params: dict[str, str]) -> None:
        self._request("POST", self._collection, {"name": name, **params})

    def update(self, name: str, params: dict[str, str]) -> None:
        self._request("POST", self._item(name), params)

    def delete(self, name: str) -> None:
        self._request("DELETE", self._item(name))


def _messages(body: bytes) -> str:
    try:
        return "; ".join(m.get("text", "") for m in json.loads(body).get("messages", []))
    except (ValueError, AttributeError):
        return body.decode(errors="replace")[:200]
