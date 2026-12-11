"""Web search results used as untrusted, citable context."""

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class WebHit:
    title: str
    url: str
    text: str


class WebSearcher(Protocol):
    def search(self, query: str) -> list[WebHit]: ...
