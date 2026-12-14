from cra.agent.highlight import claims_for, quote_with, supporting_sentence

CHUNK = (
    "SC-7 BOUNDARY PROTECTION. Control: Monitor and control communications at the external "
    "managed interfaces to the system. Implement subnetworks for publicly accessible system "
    "components that are physically or logically separated from internal organizational "
    "networks. Connect to external networks only through managed interfaces consisting of "
    "boundary protection devices such as gateways, firewalls and encrypted tunnels."
)


def test_claims_are_the_answer_sentences_that_cite_the_chunk():
    text = "Use a firewall [s:SC-7:0]. Rotate keys [s:SC-12:0].\n- Separate public parts [s:SC-7:0]"
    assert claims_for(text, "s:SC-7:0") == ["Use a firewall.", "- Separate public parts"]


def test_picks_the_sentence_that_shares_the_most_words_with_the_claims():
    claims = ["Only connect to external networks through firewalls and gateways."]
    best = supporting_sentence(CHUNK, claims)
    assert best.startswith("Connect to external networks only through managed interfaces")


def test_no_sentence_when_nothing_matches():
    assert supporting_sentence(CHUNK, ["Rotate encryption keys every year."]) is None


def test_quote_moves_to_show_a_sentence_past_the_first_300_characters():
    best = supporting_sentence(CHUNK, ["external networks through gateways firewalls"])
    quote = quote_with(CHUNK, best, size=300)
    assert best in quote and quote.startswith("…")
    assert quote_with(CHUNK, None, size=300) == CHUNK[:300]
