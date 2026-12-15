"""Weekly discovery: new and changed documents from trusted publishers only."""

import pytest

from cra.corpus.discover import Discoverer, slug_for
from cra.corpus.models import load_sources
from cra.corpus.publishers import Publisher

PDF = b"%PDF-1.7\n" + b"x" * 200


def _pub(**kw):
    base = {
        "id": "nist",
        "name": "NIST",
        "domains": ["csrc.nist.gov", "nvlpubs.nist.gov"],
        "licence": "open",
        "licence_note": "US government work",
        "crawl": {
            "seeds": ["https://csrc.nist.gov/publications/sp800"],
            "follow": r"^https://csrc\.nist\.gov/pubs/sp/800/\w+/final$",
            "documents": r"^https://nvlpubs\.nist\.gov/nistpubs/.+\.pdf$",
            "depth": 2,
        },
        "max_new_per_run": 2,
    }
    base.update(kw)
    return Publisher(**base)


class Web:
    """A fake internet: url -> (status, headers, body)."""

    def __init__(self, pages):
        self.pages = pages
        self.asked = []

    def get(self, url):
        self.asked.append(url)
        if url not in self.pages:
            return 404, {}, b""
        status, body, *rest = self.pages[url]
        return status, (rest[0] if rest else {}), body


def _html(*links):
    return (
        "<html><body>" + "".join(f'<a href="{h}">x</a>' for h in links) + "</body></html>"
    ).encode()


SITE = {
    "https://csrc.nist.gov/robots.txt": (200, b""),
    "https://nvlpubs.nist.gov/robots.txt": (200, b""),
    "https://csrc.nist.gov/publications/sp800": (
        200,
        _html(
            "/pubs/sp/800/207/final",
            "/pubs/sp/800/171/final",
            "https://evil.example/pubs/sp/800/1/final",
        ),
    ),
    "https://csrc.nist.gov/pubs/sp/800/207/final": (
        200,
        _html("https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf"),
    ),
    "https://csrc.nist.gov/pubs/sp/800/171/final": (
        200,
        _html(
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-171r3.pdf",
            "https://evil.example/fake.pdf",
        ),
    ),
    "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf": (200, PDF),
    "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-171r3.pdf": (200, PDF),
}


def test_new_documents_on_trusted_domains_are_downloaded_and_listed_as_sources(tmp_path):
    web = Web(SITE)
    report = Discoverer(tmp_path, web.get, sleep=lambda s: None).run([_pub()], known=[])
    names = sorted(p.name for p in tmp_path.glob("*.pdf"))
    assert names == ["nist-nist-sp-800-171r3.pdf", "nist-nist-sp-800-207.pdf"]
    assert not any("evil.example" in u for u in web.asked)  # never leaves the allow-list
    srcs = load_sources(tmp_path / "sources-auto.yaml")
    assert {s.id for s in srcs} == {"nist-nist-sp-800-207", "nist-nist-sp-800-171r3"}
    assert all(s.fetch == "manual" or s.url.startswith("https://nvlpubs.nist.gov/") for s in srcs)
    assert report["publishers"]["nist"]["new"] == 2


def test_a_second_run_adds_nothing_and_respects_the_weekly_cap(tmp_path):
    Discoverer(tmp_path, Web(SITE).get, sleep=lambda s: None).run([_pub()], known=[])
    report = Discoverer(tmp_path, Web(SITE).get, sleep=lambda s: None).run([_pub()], known=[])
    assert report["publishers"]["nist"]["new"] == 0
    capped = tmp_path / "capped"
    capped.mkdir()
    r = Discoverer(capped, Web(SITE).get, sleep=lambda s: None).run(
        [_pub(max_new_per_run=1)], known=[]
    )
    assert r["publishers"]["nist"]["new"] == 1 and r["publishers"]["nist"]["skipped_cap"] == 1


def test_a_document_already_in_sources_yaml_is_not_added_twice(tmp_path):
    known = ["https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf"]
    report = Discoverer(tmp_path, Web(SITE).get, sleep=lambda s: None).run([_pub()], known=known)
    assert report["publishers"]["nist"]["new"] == 1


def test_a_web_page_saved_as_pdf_is_refused(tmp_path):
    site = dict(SITE)
    site["https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf"] = (
        200,
        b"<!DOCTYPE html>bot check",
    )
    report = Discoverer(tmp_path, Web(site).get, sleep=lambda s: None).run([_pub()], known=[])
    assert report["publishers"]["nist"]["new"] == 1
    assert any("not a PDF" in e for e in report["publishers"]["nist"]["errors"])


def test_robots_txt_is_respected(tmp_path):
    site = dict(SITE)
    site["https://csrc.nist.gov/robots.txt"] = (200, b"User-agent: *\nDisallow: /pubs/\n")
    report = Discoverer(tmp_path, Web(site).get, sleep=lambda s: None).run([_pub()], known=[])
    assert report["publishers"]["nist"]["new"] == 0


def test_licensed_publisher_is_watched_and_never_downloaded(tmp_path):
    pci = Publisher(
        id="pci",
        name="PCI SSC",
        domains=["www.pcisecuritystandards.org"],
        licence="licensed",
        licence_note="download after accepting the licence",
        watch={
            "url": "https://www.pcisecuritystandards.org/document_library/",
            "version": r"PCI DSS v(\d+\.\d+(?:\.\d+)?)",
        },
    )
    site = {
        "https://www.pcisecuritystandards.org/robots.txt": (200, b""),
        "https://www.pcisecuritystandards.org/document_library/": (
            200,
            b"<p>PCI DSS v4.0.1</p><p>PCI DSS v4.1</p>",
        ),
    }
    d = Discoverer(tmp_path, Web(site).get, sleep=lambda s: None)
    first = d.run([pci], known=[])
    assert first["publishers"]["pci"]["latest_version"] == "4.1"
    assert first["publishers"]["pci"]["new_version"] is True  # first sighting is reported
    again = Discoverer(tmp_path, Web(site).get, sleep=lambda s: None).run([pci], known=[])
    assert again["publishers"]["pci"]["new_version"] is False
    assert not list(tmp_path.glob("*.pdf"))


def test_a_changed_document_is_downloaded_again(tmp_path):
    web = Web(SITE)
    Discoverer(tmp_path, web.get, sleep=lambda s: None).run([_pub()], known=[])
    site = dict(SITE)
    newer = b"%PDF-1.7\n" + b"y" * 400
    site["https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf"] = (
        200,
        newer,
    )
    report = Discoverer(tmp_path, Web(site).get, sleep=lambda s: None).run([_pub()], known=[])
    assert (tmp_path / "nist-nist-sp-800-207.pdf").read_bytes() == newer
    assert report["publishers"]["nist"]["updated"] == 1


def test_slugs_are_safe_file_names():
    assert slug_for("nist", "https://x/NIST.SP.800-207.pdf") == "nist-nist-sp-800-207"
    assert "/" not in slug_for("g", "https://cloud.google.com/iam/docs/../../etc/passwd")


@pytest.mark.parametrize("bad", ["file:///etc/passwd", "http://csrc.nist.gov/x.pdf"])
def test_only_https_urls_are_fetched(tmp_path, bad):
    site = dict(SITE)
    site["https://csrc.nist.gov/publications/sp800"] = (200, _html(bad))
    web = Web(site)
    Discoverer(tmp_path, web.get, sleep=lambda s: None).run([_pub()], known=[])
    assert bad not in web.asked


def test_ingest_reads_discovered_sources_next_to_sources_yaml(tmp_path):
    from cra.corpus.models import load_sources as ls

    repo = tmp_path / "sources.yaml"
    repo.write_text(
        "sources:\n  - {id: a, name: A, url: 'https://x/a.pdf', licence: l, fetch: auto}\n"
    )
    auto = tmp_path / "sources-auto.yaml"
    auto.write_text(
        "sources:\n  - {id: b, name: B, url: 'https://x/b.pdf', licence: l, fetch: auto}\n"
        "  - {id: a, name: dup, url: 'https://x/a2.pdf', licence: l, fetch: auto}\n"
    )
    ids = [s.id for s in ls(repo, extra=auto)]
    assert ids == ["a", "b"]  # sources.yaml wins on an id clash
    assert [s.id for s in ls(repo, extra=tmp_path / "missing.yaml")] == ["a"]


def test_a_full_index_takes_no_new_documents(tmp_path):
    report = Discoverer(tmp_path, Web(SITE).get, sleep=lambda s: None).run(
        [_pub()], known=[], allow_new=False
    )
    assert report["publishers"]["nist"]["new"] == 0
    assert report["publishers"]["nist"]["skipped_full"] == 2


def test_discovery_units_and_files_reach_the_vm():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    ops = (root / "deploy/ops.sh").read_text()
    assert "deploy/systemd/cra-discover.timer:/etc/systemd/system/cra-discover.timer" in ops
    assert "cra-discover.timer" in ops[ops.index("ensure_units() {") :]
    assert "publishers.yaml ." in (root / "Dockerfile").read_text()
    assert "publishers" in (root / ".github/workflows/ci.yml").read_text()
    assert "--discover)" in (root / "deploy/run-eval.sh").read_text()


def test_a_document_moved_to_a_new_host_updates_the_old_entry(tmp_path):
    import yaml

    from cra.corpus.discover import AUTO_SOURCES, moved_from

    old = "https://cloud.google.com/iam/docs/x-security"
    new = "https://docs.cloud.google.com/iam/docs/x-security"
    assert moved_from(new) == old and moved_from(old) is None
    (tmp_path / AUTO_SOURCES).write_text(
        yaml.safe_dump(
            {
                "sources": [
                    {
                        "id": "gcp-x-security",
                        "name": "x",
                        "url": old,
                        "licence": "cc",
                        "fetch": "auto",
                        "id_pattern": "",
                    }
                ]
            }
        )
    )
    seed = "https://docs.cloud.google.com/iam/docs/start"
    pub = Publisher(
        id="gcp",
        name="GCP",
        domains=["docs.cloud.google.com"],
        licence="open",
        crawl={
            "seeds": [seed],
            "documents": r"^https://docs\.cloud\.google\.com/iam/docs/x-.*$",
            "depth": 0,
        },
    )
    pages = {
        "https://docs.cloud.google.com/robots.txt": (200, {}, b""),
        seed: (200, {}, f'<a href="{new}">x</a>'.encode()),
        new: (200, {}, b"<html><body>updated page</body></html>"),
    }
    d = Discoverer(tmp_path, lambda u: pages.get(u, (404, {}, b"")), sleep=lambda s: None)
    report = d.run([pub], known=[])
    assert report["publishers"]["gcp"]["new"] == 0 and report["publishers"]["gcp"]["updated"] == 1
    auto = yaml.safe_load((tmp_path / AUTO_SOURCES).read_text())["sources"]
    assert [(a["id"], a["url"]) for a in auto] == [("gcp-x-security", new)]
