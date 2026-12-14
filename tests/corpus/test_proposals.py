"""New publishers are proposed by email, never added by the crawler; the owner's click
adds them (only official sites are proposed)."""

import yaml
from fastapi.testclient import TestClient

from cra.corpus.discover import Discoverer
from cra.corpus.proposals import (
    decide,
    is_official,
    make_decision_token,
    read_decision_token,
    update_proposals,
)
from cra.corpus.publishers import load_publishers
from tests.corpus.test_discover import SITE, Web, _html, _pub


def test_only_official_sites_qualify():
    assert is_official("www.cisa.gov") and is_official("www.cert-in.org.in")
    assert not is_official("random.org.in")
    assert is_official("www.meity.gov.in") and is_official("digital-strategy.ec.europa.eu")
    assert is_official("www.iso.org")
    assert not is_official("nist-security-guide.com") and not is_official("gov.evil.com")


def test_discovery_collects_links_to_other_sites_without_fetching_them(tmp_path):
    site = dict(SITE)
    site["https://csrc.nist.gov/pubs/sp/800/207/final"] = (
        200,
        _html(
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf",
            "https://www.cisa.gov/zero-trust-maturity-model",
        ),
    )
    web = Web(site)
    d = Discoverer(tmp_path, web.get, sleep=lambda s: None)
    d.run([_pub()], known=[])
    assert "www.cisa.gov" in d.outbound
    assert not any("cisa.gov" in u for u in web.asked)


def test_a_site_is_proposed_once_after_enough_references(tmp_path):
    state = tmp_path / "proposals.json"
    refs = {
        "www.cisa.gov": {
            (f"https://csrc.nist.gov/p{i}", f"https://www.cisa.gov/d{i}") for i in range(3)
        }
    }
    first = update_proposals(state, refs, known_hosts={"csrc.nist.gov"})
    assert [p["host"] for p in first] == ["www.cisa.gov"]
    assert update_proposals(state, refs, known_hosts=set()) == []  # not proposed twice
    few = {"www.nsa.gov": {("https://csrc.nist.gov/p", "https://www.nsa.gov/x")}}
    assert update_proposals(state, few, known_hosts=set()) == []  # one reference is not enough
    junk = {
        "blog.example.com": {
            (f"https://csrc.nist.gov/p{i}", "https://blog.example.com/x") for i in range(9)
        }
    }
    assert update_proposals(state, junk, known_hosts=set()) == []


def test_tokens_are_signed_and_carry_the_decision():
    tok = make_decision_token("s3cret", "www.cisa.gov", "approve")
    assert read_decision_token("s3cret", tok) == ("www.cisa.gov", "approve")
    assert read_decision_token("other", tok) is None
    assert read_decision_token("s3cret", tok + "x") is None


def test_approving_adds_a_publisher_that_discovery_then_uses(tmp_path):
    state, approved = tmp_path / "proposals.json", tmp_path / "publishers-approved.yaml"
    refs = {
        "www.cisa.gov": {
            (f"https://csrc.nist.gov/p{i}", f"https://www.cisa.gov/d{i}.pdf") for i in range(3)
        }
    }
    update_proposals(state, refs, known_hosts=set())
    assert decide(state, approved, "www.cisa.gov", "approve") == "approved"
    pubs = load_publishers(_repo(tmp_path), extra=approved)
    cisa = next(p for p in pubs if p.domains == ["www.cisa.gov"])
    assert cisa.licence == "open" and cisa.crawl.include_seeds
    assert sorted(cisa.crawl.seeds) == [f"https://www.cisa.gov/d{i}.pdf" for i in range(3)]
    assert decide(state, approved, "www.cisa.gov", "reject") == "already decided"


def test_rejected_sites_are_never_added(tmp_path):
    state, approved = tmp_path / "proposals.json", tmp_path / "publishers-approved.yaml"
    refs = {"www.nsa.gov": {(f"https://a/p{i}", f"https://www.nsa.gov/d{i}") for i in range(3)}}
    update_proposals(state, refs, known_hosts=set())
    assert decide(state, approved, "www.nsa.gov", "reject") == "rejected"
    assert not approved.exists() or "nsa" not in approved.read_text()


def _repo(tmp_path):
    p = tmp_path / "publishers.yaml"
    p.write_text(yaml.safe_dump({"publishers": [_pub().model_dump()]}))
    return p


def test_owner_confirms_from_the_email_link(tmp_path):
    from cra.api.app import create_app
    from cra.config import Settings
    from tests.api.test_access_flow import OWNER, FakeOAuth, FakeStore, Mail

    s = Settings(
        _env_file=None,
        data_dir=tmp_path,
        session_secret="k",
        owner_email=OWNER,
        public_url="https://rag.example",
        basic_auth_user="a",
        basic_auth_password="b",
    )
    app = create_app(
        settings=s, store=FakeStore(), agent_factory=lambda: None, mailer=Mail(), oauth=FakeOAuth()
    )
    refs = {
        "www.cisa.gov": {(f"https://a/p{i}", f"https://www.cisa.gov/d{i}.pdf") for i in range(3)}
    }
    update_proposals(tmp_path / "discovery" / "proposals.json", refs, known_hosts=set())
    c = TestClient(app, base_url="https://rag.example")
    tok = make_decision_token("k", "www.cisa.gov", "approve")
    page = c.get(f"/admin/publisher?token={tok}")
    assert page.status_code == 200 and "www.cisa.gov" in page.text and "<form" in page.text
    assert not (
        tmp_path / "publishers-approved.yaml"
    ).exists()  # a GET (link preview) decides nothing
    done = c.post(
        "/admin/publisher", data={"token": tok}, headers={"origin": "https://rag.example"}
    )
    assert done.status_code == 200 and "approved" in done.text
    assert "www.cisa.gov" in (tmp_path / "publishers-approved.yaml").read_text()
    assert c.get("/admin/publisher?token=bad").status_code == 400
