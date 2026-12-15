"""Caddyfile: the client address the app sees cannot be chosen by the client."""

import re
from pathlib import Path

CADDYFILE = (Path(__file__).resolve().parents[2] / "Caddyfile").read_text()


def _blocks(directive: str) -> list[str]:
    """Bodies of every `<directive> ... {` block (one level of nesting is enough here)."""
    return re.findall(rf"^\s*{directive}\b[^\n{{]*\{{(.*?)^\s*\}}", CADDYFILE, re.M | re.S)


def test_client_ip_is_the_right_most_untrusted_address():
    # The OCI load balancer appends the real address to the X-Forwarded-For a client sent;
    # Caddy's default reads the left-most entry, which the client chose.
    servers = _blocks("servers")
    assert servers and "trusted_proxies_strict" in servers[0]


def test_every_proxy_to_the_app_sends_only_the_resolved_client_ip():
    # uvicorn --forwarded-allow-ips '*' takes the left-most entry: a forwarded chain would
    # let anyone pick their address for the rate limit and the failed-login lockout.
    proxies = _blocks(r"reverse_proxy app:8000")
    assert len(proxies) == CADDYFILE.count("reverse_proxy app:8000") >= 3
    for body in proxies:
        assert "header_up X-Forwarded-For {client_ip}" in body


def test_hsts_without_subdomains():
    assert re.search(r'Strict-Transport-Security "max-age=\d{8,}"', CADDYFILE)
    assert "includeSubDomains" not in CADDYFILE
