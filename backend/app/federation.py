"""Server-to-server (federated) Q-Mail delivery helpers.

A node only trusts:
  * explicitly configured peers (`QMAIL_FEDERATION_PEERS=domain=http://host:port,...`), or
  * an HTTPS domain whose `/.well-known/qmail` document resolves to a public IP.

Published public keys are fetched from the sender's/recipient's own node and
their content-addressed bundle is verified before use. No key material is
trusted just because it appeared inside a delivery request.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from urllib.parse import quote

import httpx

from .config import Settings

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
WELL_KNOWN_MAX_BYTES = 16_384
KEY_RESPONSE_MAX_BYTES = 32_768
DELIVERY_RESPONSE_MAX_BYTES = 65_536


class FederationError(Exception):
    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


class Router:
    def __init__(self, settings: Settings):
        self.node_domain = settings.node_domain.strip().lower()
        self.peers = {
            d.strip().lower(): u.strip().rstrip("/")
            for d, u in settings.federation_peers.items()
            if d.strip() and u.strip().startswith(("http://", "https://"))
        }
        self.timeout = settings.federation_timeout
        self._cache: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def domain_of(email: str) -> str:
        email = email.strip().lower()
        if "@" not in email:
            return ""
        return email.rsplit("@", 1)[1]

    def resolve(self, email: str) -> str | None:
        """Return the base URL of the node hosting `email`, or None if local/unknown."""
        domain = self.domain_of(email)
        if not domain:
            return None
        if domain in self.peers:
            return self.peers[domain]
        # Our own domain is never resolved over the network.
        if self.node_domain and domain == self.node_domain:
            return None
        if not DOMAIN_RE.match(domain):
            return None
        now = time.time()
        with self._lock:
            hit = self._cache.get(domain)
            if hit and hit[1] > now:
                return hit[0] or None
        url = self._well_known(domain)
        with self._lock:
            self._cache[domain] = (url or "", now + 300)
        return url

    def _well_known(self, domain: str) -> str | None:
        """Auto-discover an HTTPS Q-Mail node. Only public unicast IPs are allowed (anti-SSRF)."""
        try:
            infos = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
        except OSError:
            return None
        if not infos:
            return None
        for info in infos:
            try:
                ip = ipaddress.ip_address(info[4][0])
            except ValueError:
                return None
            if not ip.is_global:        # never auto-discover loopback/private/LAN targets
                return None
        try:
            url = f"https://{domain}"
            r = self._request("GET", url + "/.well-known/qmail", max_bytes=WELL_KNOWN_MAX_BYTES)
            if r.status_code != 200:
                return None
            data = r.json()
            if not isinstance(data, dict) or data.get("service") != "qmail":
                return None
            if int(data.get("version", 0)) < 1:
                return None
            return url
        except Exception:
            return None

    def _request(self, method: str, url: str, max_bytes: int, **kwargs) -> httpx.Response:
        try:
            with httpx.Client(
                timeout=self.timeout,
                follow_redirects=False,
                trust_env=False,
                headers={"Accept": "application/json", "User-Agent": "Q-Mail/1"},
            ) as client:
                with client.stream(method, url, **kwargs) as r:
                    chunks: list[bytes] = []
                    total = 0
                    for chunk in r.iter_bytes():
                        total += len(chunk)
                        if total > max_bytes:
                            raise FederationError("remote Q-Mail node response was too large")
                        chunks.append(chunk)
                    return httpx.Response(
                        r.status_code, headers=r.headers, content=b"".join(chunks)
                    )
        except FederationError:
            raise
        except httpx.TimeoutException:
            raise FederationError("remote Q-Mail node timed out") from None
        except Exception as e:
            raise FederationError(f"could not reach remote Q-Mail node: {e}") from None

    def fetch_public_keys(self, node_url: str, email: str) -> dict:
        url = f"{node_url}/public-keys/{quote(email.strip().lower(), safe='')}"
        r = self._request("GET", url, max_bytes=KEY_RESPONSE_MAX_BYTES)
        if r.status_code == 404:
            raise FederationError(f"{email} is not a user on {node_url}", 404)
        if r.status_code != 200:
            raise FederationError(f"remote key lookup failed (HTTP {r.status_code})")
        try:
            data = r.json()
        except ValueError:
            raise FederationError("remote node returned an invalid key response") from None
        if not isinstance(data, dict):
            raise FederationError("remote node returned an invalid key response")
        return data

    def deliver(self, node_url: str, payload: dict) -> dict:
        r = self._request(
            "POST", f"{node_url}/federation/deliver", max_bytes=DELIVERY_RESPONSE_MAX_BYTES, json=payload
        )
        try:
            data = r.json()
        except ValueError:
            data = {}
        detail = data.get("detail") if isinstance(data, dict) else None
        if r.status_code == 404:
            raise FederationError(str(detail or "recipient not found on remote node"), 404)
        if r.status_code == 429:
            raise FederationError(str(detail or "remote node rate limit reached"), 429)
        if r.status_code >= 400:
            raise FederationError(str(detail or f"remote delivery failed (HTTP {r.status_code})"))
        if not isinstance(data, dict) or not data.get("success"):
            raise FederationError("remote node did not confirm delivery")
        return data
