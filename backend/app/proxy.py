"""SSRF- and size-protected proxy for fetching a remote user's key bundle.

The browser asks its own server to fetch remote keys, so opening a mailbox
does not reveal the user's IP address to every sender's server.  The proxy only
allows HTTPS public destinations (HTTP loopback only when explicitly enabled
for tests), rejects redirects, checks every resolved IP and caps the response.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

import httpx


class FetchError(Exception):
    pass


def _ip_blocked(ip: str, allow_private: bool) -> bool:
    addr = ipaddress.ip_address(ip)
    if allow_private and (addr.is_loopback or addr.is_private):
        return False
    return not addr.is_global or addr.is_multicast or addr.is_loopback or addr.is_private \
        or addr.is_link_local or addr.is_reserved or addr.is_unspecified


def validate_url(url: str, allow_private: bool = False) -> None:
    try:
        u = urlsplit(url)
    except Exception:
        raise FetchError("invalid URL") from None
    if u.username or u.password or u.fragment:
        raise FetchError("invalid URL")
    host = (u.hostname or "").lower()
    if not host:
        raise FetchError("invalid URL")
    local_ok = allow_private and host in ("localhost", "127.0.0.1", "::1")
    if u.scheme != "https" and not (local_ok and u.scheme == "http"):
        raise FetchError("only HTTPS URLs are allowed")
    if not local_ok:
        try:
            infos = socket.getaddrinfo(host, u.port or 443, type=socket.SOCK_STREAM)
        except OSError:
            raise FetchError("hostname could not be resolved") from None
        if not infos:
            raise FetchError("hostname could not be resolved")
        for info in infos:
            if _ip_blocked(info[4][0], allow_private):
                raise FetchError("destination address is not allowed")


async def safe_get(url: str, max_bytes: int, timeout: float = 8.0,
                   allow_private: bool = False) -> bytes:
    validate_url(url, allow_private)
    try:
        async with httpx.AsyncClient(follow_redirects=False, timeout=timeout) as client:
            async with client.stream("GET", url) as r:
                if r.status_code >= 300:
                    raise FetchError(f"upstream returned {r.status_code}")
                length = r.headers.get("content-length")
                if length and length.isdigit() and int(length) > max_bytes:
                    raise FetchError("response too large")
                chunks = []
                total = 0
                async for chunk in r.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise FetchError("response too large")
                    chunks.append(chunk)
                return b"".join(chunks)
    except FetchError:
        raise
    except Exception as e:
        raise FetchError(f"fetch failed: {e}") from None
