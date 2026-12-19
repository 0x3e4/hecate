"""Fetching CSAF 2.0 data: provider metadata, ROLIE feeds, directories and documents.

A source is entered in the UI, so every URL is remote input: http(s) only, no
credentials, public addresses unless ``CSAF_ALLOW_PRIVATE_HOSTS``, no redirects
(the error names the target instead), bodies capped.
"""
from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from dateutil import parser as date_parser

from app.core.config import settings
from app.services.http.public_host import is_public_url
from app.services.http.ssl import get_http_verify
from app.services.ingestion.cert_feed_client import _refuse_dtd, safe_url
from app.utils.strings import has_control_chars

MAX_URL_CHARS = 500
WELL_KNOWN = "/.well-known/csaf/provider-metadata.json"


class CsafError(Exception):
    """A CSAF source could not be read. ``kind`` is stable, ``message`` is for people."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message


@dataclass(frozen=True)
class Distribution:
    kind: str  # "rolie" | "directory" | "rss"
    url: str
    tlp: str | None = None


@dataclass(frozen=True)
class Listed:
    url: str
    updated: datetime
    tlp: str | None = None


def check_url(value: str) -> str:
    """A source address: a host name alone means its ``/.well-known/csaf/provider-metadata.json``."""
    candidate = (value or "").strip()
    if not candidate or len(candidate) > MAX_URL_CHARS or has_control_chars(candidate):
        raise CsafError("invalid_url", "Enter an address of at most 500 characters.")
    if "://" not in candidate:
        host = candidate.strip("/")
        if "/" in host or not host:
            raise CsafError("invalid_url", "Enter an http(s) address or a host name.")
        candidate = f"https://{host}{WELL_KNOWN}"
    parts = urlsplit(candidate)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise CsafError("invalid_url", "Only http and https addresses with a host name work.")
    if parts.username or parts.password:
        raise CsafError("invalid_url", "Leave user name and password out of the address.")
    return candidate


def _date(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = date_parser.isoparse(value.strip())
    except (ValueError, OverflowError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_provider_metadata(data: Any) -> list[Distribution]:
    if not isinstance(data, dict) or not isinstance(data.get("distributions"), list):
        raise CsafError("invalid", "This is not a CSAF provider-metadata.json.")
    found: list[Distribution] = []
    for dist in data["distributions"]:
        if not isinstance(dist, dict):
            continue
        directory = safe_url(dist.get("directory_url")) if isinstance(dist.get("directory_url"), str) else None
        if directory:
            found.append(Distribution("directory", directory if directory.endswith("/") else directory + "/"))
        rolie = dist.get("rolie") if isinstance(dist.get("rolie"), dict) else {}
        for feed in rolie.get("feeds") or []:
            url = safe_url(feed.get("url")) if isinstance(feed, dict) and isinstance(feed.get("url"), str) else None
            if url:
                found.append(Distribution("rolie", url, str(feed.get("tlp_label") or "").upper() or None))
    return found


def parse_rolie_feed(data: Any, base: str, tlp: str | None) -> list[Listed]:
    feed = data.get("feed") if isinstance(data, dict) else None
    if not isinstance(feed, dict) or not isinstance(feed.get("entry"), list):
        raise CsafError("invalid", "This is not a ROLIE feed.")
    listed: list[Listed] = []
    for entry in feed["entry"]:
        if not isinstance(entry, dict):
            continue
        updated = _date(entry.get("updated")) or _date(entry.get("published"))
        href = None
        content = entry.get("content")
        if isinstance(content, dict) and isinstance(content.get("src"), str):
            href = content["src"]
        if not href:
            for link in entry.get("link") or []:
                if isinstance(link, dict) and link.get("rel") == "self" and isinstance(link.get("href"), str):
                    href = link["href"]
                    break
        url = safe_url(urljoin(base, href)) if href else None
        if url and updated:
            listed.append(Listed(url, updated, tlp))
    return listed


_REVISED = re.compile(r"revised\s+on\s+(\d{4}-\d{2}-\d{2})", re.IGNORECASE)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _namespace(tag: str) -> str:
    return tag[1:].split("}", 1)[0].lower() if tag.startswith("{") else ""


def _rss_date(value: str | None) -> datetime | None:
    if not value or not value.strip():
        return None
    try:
        parsed = date_parser.parse(value.strip())
    except (ValueError, OverflowError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_csaf_rss(body: bytes, base: str) -> list[Listed]:
    """An RSS or Atom feed whose items link a CSAF document in a ``csaf`` namespace (Fortinet's PSIRT feed).

    The item's date is its newest one: Fortinet keeps ``pubDate`` and writes
    "Revised on <date>" into the description when it changes an advisory.
    """
    try:
        _refuse_dtd(body)
        root = ET.fromstring(body)
    except (ValueError, ET.ParseError) as exc:
        raise CsafError("invalid", "This is not a feed.") from exc
    listed: list[Listed] = []
    for element in root.iter():
        if _local(element.tag) not in ("item", "entry"):
            continue
        href: str | None = None
        dates: list[datetime] = []
        for child in element:
            name, text = _local(child.tag), (child.text or "").strip()
            if name == "link" and "csaf" in _namespace(child.tag):
                href = text or child.get("href")
            elif name in ("pubdate", "updated", "published", "date"):
                parsed = _rss_date(text)
                if parsed:
                    dates.append(parsed)
            elif name in ("description", "summary", "content"):
                dates.extend(d for d in (_rss_date(m) for m in _REVISED.findall(text)) if d)
        url = safe_url(urljoin(base, href)) if href else None
        if url and dates:
            listed.append(Listed(url, max(dates)))
    if not listed:
        raise CsafError("invalid", "The feed links no CSAF documents.")
    return listed


def parse_changes_csv(text: str, directory: str) -> list[Listed]:
    listed: list[Listed] = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 2:
            continue
        path, updated = row[0].strip(), _date(row[1])
        if not path.lower().endswith(".json") or not updated or ".." in path or path.startswith("/"):
            continue
        url = safe_url(urljoin(directory, path))
        if url and url.startswith(directory):
            listed.append(Listed(url, updated))
    return listed


class CsafClient:
    def __init__(self, *, client: httpx.AsyncClient | None = None, allow_private: bool | None = None) -> None:
        self._client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(settings.csaf_timeout_seconds, connect=10.0),
            headers={"User-Agent": settings.ingestion_user_agent},
            verify=get_http_verify(),
            follow_redirects=False,
        )
        self._allow_private = settings.csaf_allow_private_hosts if allow_private is None else allow_private

    async def close(self) -> None:
        await self._client.aclose()

    async def get(self, url: str, *, max_bytes: int) -> bytes:
        if not self._allow_private and not await is_public_url(url):
            raise CsafError("private_host", "The host resolves to a private address.")
        try:
            async with self._client.stream("GET", url) as response:
                if response.is_redirect:
                    location = safe_url(urljoin(url, response.headers.get("location", "")))
                    hint = f" Use {location} instead." if location else ""
                    raise CsafError("redirect", f"The address redirects.{hint}")
                if response.status_code in (401, 403):
                    raise CsafError("http_status", f"HTTP {response.status_code}: the address needs a sign-in.")
                if response.status_code != 200:
                    raise CsafError("http_status", f"HTTP {response.status_code}.")
                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise CsafError("too_large", f"The answer is larger than {max_bytes // (1024 * 1024)} MB.")
                    chunks.append(chunk)
                return b"".join(chunks)
        except httpx.TimeoutException as exc:
            raise CsafError("timeout", "No answer in time.") from exc
        except httpx.HTTPError as exc:
            raise CsafError("unreachable", "The host could not be reached.") from exc

    async def get_json(self, url: str, *, max_bytes: int) -> Any:
        body = await self.get(url, max_bytes=max_bytes)
        try:
            return json.loads(body)
        except ValueError as exc:
            raise CsafError("invalid", "The answer is not JSON.") from exc

    async def distributions(self, url: str) -> list[Distribution]:
        """What a source address points at: provider metadata, one ROLIE feed or a directory."""
        if url.endswith("/") or url.endswith("changes.csv"):
            return [Distribution("directory", url.rsplit("changes.csv", 1)[0])]
        body = await self.get(url, max_bytes=settings.csaf_max_feed_mb * 1024 * 1024)
        if body.lstrip()[:1] == b"<":
            parse_csaf_rss(body, url)
            return [Distribution("rss", url)]
        try:
            data = json.loads(body)
        except ValueError as exc:
            raise CsafError("invalid", "The answer is not JSON.") from exc
        if isinstance(data, dict) and "distributions" in data:
            found = parse_provider_metadata(data)
            if not found:
                raise CsafError("invalid", "The provider metadata lists no directory and no ROLIE feed.")
            return found
        if isinstance(data, dict) and "feed" in data:
            return [Distribution("rolie", url)]
        raise CsafError("invalid", "Not a provider-metadata.json, ROLIE feed, directory or feed with CSAF links.")

    async def list_documents(self, distribution: Distribution) -> list[Listed]:
        if distribution.kind == "directory":
            body = await self.get(urljoin(distribution.url, "changes.csv"), max_bytes=settings.csaf_max_feed_mb * 1024 * 1024)
            return parse_changes_csv(body.decode("utf-8", "replace"), distribution.url)
        if distribution.kind == "rss":
            body = await self.get(distribution.url, max_bytes=settings.csaf_max_feed_mb * 1024 * 1024)
            return parse_csaf_rss(body, distribution.url)
        data = await self.get_json(distribution.url, max_bytes=settings.csaf_max_feed_mb * 1024 * 1024)
        return parse_rolie_feed(data, distribution.url, distribution.tlp)

    async def document(self, url: str) -> Any:
        return await self.get_json(url, max_bytes=settings.csaf_max_document_mb * 1024 * 1024)
