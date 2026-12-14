"""Local (CPU) embedding for the A/B against Gemini embedding; no fastembed needed here."""

from cra.llm.local_embed import LocalEmbedder, enough_memory


class FakeModel:
    def __init__(self):
        self.seen = []

    def embed(self, texts):
        self.seen.extend(texts)
        return [[float(len(t)), 1.0] for t in texts]


def test_queries_get_the_bge_search_prefix_and_documents_do_not():
    model = FakeModel()
    emb = LocalEmbedder(model_obj=model)
    emb.embed(["boundary protection"], task="document")
    emb.embed(["what is SC-7?"], task="query")
    assert model.seen[0] == "boundary protection"
    assert model.seen[1].startswith("Represent this sentence") and model.seen[1].endswith("SC-7?")


def test_vectors_are_plain_float_lists():
    vecs = LocalEmbedder(model_obj=FakeModel()).embed(["a"], task="document")
    assert vecs == [[1.0, 1.0]] and all(isinstance(v, float) for v in vecs[0])


def test_memory_guard_keeps_the_ab_off_the_1_gb_vm():
    small = "MemTotal:         967000 kB\nMemAvailable:     200000 kB\n"
    big = "MemTotal:       24000000 kB\nMemAvailable:   20000000 kB\n"
    assert enough_memory(small, min_gb=4) is False
    assert enough_memory(big, min_gb=4) is True


def test_embedder_id_differs_from_gemini_so_caches_never_mix():
    from cra.index.store import _embedder_id

    emb = LocalEmbedder(model_obj=FakeModel())
    assert _embedder_id(emb).startswith("LocalEmbedder:")
