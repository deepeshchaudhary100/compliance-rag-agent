"""CPU embedding with a small local model (bge-small), for an A/B against Gemini embedding.

Not used by the app: scripts/embed_ab.py compares retrieval with both. Needs the
`local-embed` extra (fastembed, ONNX) and a few hundred MB of RAM, so it runs only on a
VM with room for it (enough_memory), not the 1 GB one.
"""

from typing import Literal

BGE_QUERY_PREFIX = "Represent this sentence for searching relevant passages: "


def enough_memory(meminfo: str, min_gb: float) -> bool:
    """True when /proc/meminfo's MemTotal is at least min_gb."""
    for line in meminfo.splitlines():
        if line.startswith("MemTotal:"):
            return int(line.split()[1]) / 1024 / 1024 >= min_gb
    return False


class LocalEmbedder:
    def __init__(
        self,
        model: str = "BAAI/bge-small-en-v1.5",
        cache_dir: str | None = None,
        model_obj=None,
    ):
        self.model = model
        if model_obj is None:
            from fastembed import TextEmbedding  # optional extra: local-embed

            model_obj = TextEmbedding(model_name=model, cache_dir=cache_dir)
        self._model = model_obj

    def embed(self, texts: list[str], task: Literal["document", "query"]) -> list[list[float]]:
        if task == "query":
            texts = [BGE_QUERY_PREFIX + t for t in texts]
        return [[float(x) for x in v] for v in self._model.embed(texts)]
