"""Gemini (Google AI Studio) implementations of the model interfaces."""

from typing import Literal

from google import genai
from google.genai import errors, types

from cra.config import Settings
from cra.llm.retry import call_with_retry

EMBED_DIM = 768
_BATCH = 100


def is_retryable(exc: Exception) -> bool:
    if isinstance(exc, errors.APIError):
        return exc.code in {429, 500, 502, 503, 504}
    return isinstance(exc, TimeoutError | ConnectionError)


def make_client(settings: Settings) -> genai.Client:
    if not settings.gemini_api_key:
        raise RuntimeError("GEMINI_API_KEY is not set")
    return genai.Client(api_key=settings.gemini_api_key)


class GeminiEmbedder:
    def __init__(self, settings: Settings, client: genai.Client | None = None):
        self.model = settings.embed_model
        self.client = client or make_client(settings)

    def embed(self, texts: list[str], task: Literal["document", "query"]) -> list[list[float]]:
        task_type = "RETRIEVAL_DOCUMENT" if task == "document" else "RETRIEVAL_QUERY"
        config = types.EmbedContentConfig(task_type=task_type, output_dimensionality=EMBED_DIM)
        out: list[list[float]] = []
        for i in range(0, len(texts), _BATCH):
            batch = texts[i : i + _BATCH]
            result = call_with_retry(
                lambda b=batch: self.client.models.embed_content(
                    model=self.model, contents=b, config=config
                ),
                is_retryable,
            )
            out.extend(list(e.values) for e in result.embeddings)
        return out
