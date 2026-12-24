"""Citation links open the cited page or sentence, not the top of the document (and
never the chat page itself, which is what a bare "#" link did)."""

from cra.agent.links import source_link


def test_pdf_with_a_known_page_links_to_that_page():
    url = "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final/doc.pdf"
    assert source_link(url, 412, "anything") == f"{url}#page=412"


def test_pdf_page_replaces_an_existing_fragment():
    assert source_link("https://x.test/a.pdf#toc", 3) == "https://x.test/a.pdf#page=3"


def test_pdf_without_a_page_keeps_the_document_url():
    assert source_link("https://x.test/a.PDF", None, "Some sentence here") == "https://x.test/a.PDF"
    assert source_link("https://x.test/a.pdf?dl=1", None, "x") == "https://x.test/a.pdf?dl=1"


def test_html_links_to_the_cited_sentence_with_a_text_fragment():
    link = source_link(
        "https://cloud.google.com/vpc/docs/firewalls",
        None,
        "Use firewall rules to allow or deny traffic to and from VM instances, based on config.",
    )
    assert link == (
        "https://cloud.google.com/vpc/docs/firewalls"
        "#:~:text=Use%20firewall%20rules%20to%20allow%20or%20deny%20traffic"
    )


def test_text_fragment_encodes_its_reserved_characters_and_keeps_a_fragment():
    link = source_link("https://x.test/page#intro", None, "Least-privilege, deny & log")
    assert link == "https://x.test/page#intro:~:text=Least%2Dprivilege%2C%20deny%20%26%20log"


def test_no_phrase_or_no_url():
    assert source_link("https://x.test/page", None, None) == "https://x.test/page"
    assert source_link("", 4, "x") == ""  # the user's own documents have no URL
    assert source_link("javascript:alert(1)", None, "x") == ""
