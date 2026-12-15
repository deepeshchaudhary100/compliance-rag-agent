"""HTTP GET for the document fetchers (discovery, source refresh, corpus fetch).

Redirects are followed one hop at a time and every hop is checked before it is
requested: httpx's own follow_redirects would already have sent the request (for example
to the cloud metadata address 169.254.169.254) before the caller could look at the final
URL. With `hosts`, every hop must be https on one of them (discovery, refresh). Without,
any public host will do (the corpus fetch of sources.yaml, whose documents may sit behind
a CDN redirect), but never a private, loopback or link-local address. The body is read in
pieces and dropped past max_bytes, so one oversized answer cannot fill the 1 GB VM's
memory.
"""

import ipaddress
import socket
from collections.abc import Callable, Iterable
from urllib.parse import urljoin, urlparse

import httpx

REDIRECTS = {301, 302, 303, 307, 308}


class FetchRefused(Exception):
    """The URL (or a redirect) left the allowed hosts, or the body was too large."""


class GuardedGet:
    def __init__(
        self,
        hosts: Iterable[str] | None,
        user_agent: str,
        timeout: float = 60,
        max_bytes: int = 64 * 1024 * 1024,
        max_redirects: int = 5,
        transport: httpx.BaseTransport | None = None,
        resolve: Callable[[str], list[str]] | None = None,
    ):
        self.hosts = None if hosts is None else {h.lower() for h in hosts if h}
        self._resolve = resolve or _addresses
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self._client = httpx.Client(
            headers={"User-Agent": user_agent},
            follow_redirects=False,
            timeout=timeout,
            transport=transport,
        )

    def _check(self, url: str) -> None:
        u = urlparse(url)
        host = (u.hostname or "").lower()
        if self.hosts is not None:
            if u.scheme != "https" or host not in self.hosts:
                raise FetchRefused(f"not an allowed https host: {u.scheme}://{host}")
            return
        if u.scheme not in ("http", "https") or not host:
            raise FetchRefused(f"not a web URL: {url[:100]}")
        try:
            addresses = self._resolve(host)
        except OSError as exc:
            raise FetchRefused(f"cannot resolve {host}: {exc}") from exc
        for a in addresses:
            if not ipaddress.ip_address(a.split("%")[0]).is_global:
                raise FetchRefused(f"{host} is a private or local address ({a})")

    def fetch(self, url: str, headers: dict | None = None) -> tuple[int, dict, bytes]:
        """(status, response headers, body). Raises FetchRefused or httpx.HTTPError."""
        for _ in range(self.max_redirects + 1):
            self._check(url)
            with self._client.stream("GET", url, headers=headers or {}) as resp:
                if resp.status_code in REDIRECTS and "location" in resp.headers:
                    url = urljoin(url, resp.headers["location"])
                    continue
                declared = resp.headers.get("content-length", "")
                if declared.isdigit() and int(declared) > self.max_bytes:
                    raise FetchRefused(f"{declared} bytes is over the {self.max_bytes} limit")
                body = bytearray()
                for piece in resp.iter_bytes():
                    body += piece
                    if len(body) > self.max_bytes:
                        raise FetchRefused(f"body is over the {self.max_bytes} byte limit")
                return resp.status_code, dict(resp.headers), bytes(body)
        raise FetchRefused(f"more than {self.max_redirects} redirects")

    def __call__(self, url: str, headers: dict | None = None) -> tuple[int, dict, bytes]:
        """Never raises: (0, {}, reason) when the fetch failed or was refused."""
        try:
            return self.fetch(url, headers)
        except (FetchRefused, httpx.HTTPError) as exc:
            return 0, {}, f"{type(exc).__name__}: {exc}".encode()

    def close(self) -> None:
        self._client.close()


def _addresses(host: str) -> list[str]:
    return sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
