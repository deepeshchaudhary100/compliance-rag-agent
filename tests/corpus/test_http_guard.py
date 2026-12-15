"""GuardedGet: every redirect hop is checked before it is requested, and bodies are capped."""

import httpx
import pytest

from cra.corpus.http import FetchRefused, GuardedGet


def transport(routes: dict, seen: list):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return routes.get(str(request.url), httpx.Response(404))

    return httpx.MockTransport(handler)


def test_redirect_off_the_allowed_hosts_is_never_requested():
    seen = []
    routes = {
        "https://pub.example/doc.pdf": httpx.Response(
            302, headers={"location": "http://169.254.169.254/opc/v1/instance/"}
        )
    }
    get = GuardedGet({"pub.example"}, "t", transport=transport(routes, seen))
    status, _, reason = get("https://pub.example/doc.pdf")
    assert status == 0 and b"not an allowed https host" in reason
    assert seen == ["https://pub.example/doc.pdf"]  # the metadata address was not asked


def test_redirect_within_the_allowed_hosts_is_followed():
    seen = []
    routes = {
        "https://pub.example/old.pdf": httpx.Response(301, headers={"location": "/new.pdf"}),
        "https://pub.example/new.pdf": httpx.Response(200, content=b"%PDF-1.7 hi"),
    }
    get = GuardedGet({"pub.example"}, "t", transport=transport(routes, seen))
    status, _, body = get("https://pub.example/old.pdf")
    assert (status, body) == (200, b"%PDF-1.7 hi")


def test_plain_http_is_refused_in_allow_list_mode():
    get = GuardedGet({"pub.example"}, "t", transport=transport({}, []))
    assert get("http://pub.example/doc.pdf")[0] == 0


def test_body_over_the_limit_is_dropped():
    routes = {"https://pub.example/big": httpx.Response(200, content=b"x" * 2000)}
    get = GuardedGet({"pub.example"}, "t", max_bytes=1000, transport=transport(routes, []))
    with pytest.raises(FetchRefused, match="limit"):
        get.fetch("https://pub.example/big")
    assert get("https://pub.example/big")[0] == 0


def test_redirect_loop_stops():
    routes = {
        "https://pub.example/a": httpx.Response(302, headers={"location": "/b"}),
        "https://pub.example/b": httpx.Response(302, headers={"location": "/a"}),
    }
    get = GuardedGet({"pub.example"}, "t", transport=transport(routes, []))
    with pytest.raises(FetchRefused, match="redirects"):
        get.fetch("https://pub.example/a")


def test_public_mode_follows_a_cdn_but_not_a_private_address():
    addresses = {"src.example": ["93.184.216.34"], "cdn.example": ["151.101.1.1"]}
    seen = []
    routes = {
        "https://src.example/doc.pdf": httpx.Response(
            302, headers={"location": "https://cdn.example/doc.pdf"}
        ),
        "https://cdn.example/doc.pdf": httpx.Response(200, content=b"%PDF-1.7"),
        "https://src.example/evil": httpx.Response(
            302, headers={"location": "http://169.254.169.254/latest"}
        ),
        "https://src.example/internal": httpx.Response(
            302, headers={"location": "https://intranet.example/"}
        ),
    }
    addresses["intranet.example"] = ["10.0.0.5"]

    def resolve(host):
        if host in addresses:
            return addresses[host]
        return [host]  # an IP literal resolves to itself

    get = GuardedGet(None, "t", transport=transport(routes, seen), resolve=resolve)
    assert get("https://src.example/doc.pdf")[0] == 200
    assert get("https://src.example/evil")[0] == 0
    assert get("https://src.example/internal")[0] == 0
    assert "http://169.254.169.254/latest" not in seen
    assert "https://intranet.example/" not in seen


def test_fetch_corpus_one_failing_source_does_not_stop_the_others(monkeypatch, tmp_path, capsys):
    import scripts.fetch_corpus as fc
    from cra.config import Settings
    from cra.corpus.models import Source

    sources = [
        Source(id="a", name="A", url="https://a.example/a.pdf", licence="x", fetch="auto"),
        Source(id="b", name="B", url="https://b.example/b.pdf", licence="x", fetch="auto"),
    ]

    def fake_fetch(self, url, headers=None):
        if "a.example" in url:
            raise httpx.ConnectError("unreachable")
        return 200, {}, b"%PDF-1.7 b"

    monkeypatch.setattr(fc, "load_sources", lambda _: sources)
    monkeypatch.setattr(fc, "get_settings", lambda: Settings(data_dir=tmp_path))
    monkeypatch.setattr(GuardedGet, "fetch", fake_fetch)
    assert fc.main() == 1
    out = capsys.readouterr().out
    assert "[fail] a: ConnectError" in out
    assert (tmp_path / "raw" / "b.pdf").read_bytes() == b"%PDF-1.7 b"
