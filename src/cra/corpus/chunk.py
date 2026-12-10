"""Split documents into chunks that keep their control ID and section heading."""

import re

from cra.corpus.models import Chunk, Source

_TOC_LINE = re.compile(r"\.{4,}")
_MD_HEADING = re.compile(r"^#{1,3}\s+(\S.*)$")


def _heading_matcher(source: Source):
    if source.id_pattern:
        rx = re.compile(rf"^\s*({source.id_pattern})\.?\s+(\S.*)$")

        def match(line: str):
            m = rx.match(line)
            if not m or _TOC_LINE.search(line):
                return None
            return m.group(1), line.strip()

        return match

    def match_md(line: str):
        m = _MD_HEADING.match(line)
        return (None, m.group(1).strip()) if m else None

    return match_md


def _windows(text: str, max_chars: int, overlap: int) -> list[str]:
    if len(text) <= max_chars:
        return [text]
    pieces, start = [], 0
    while True:
        end = min(start + max_chars, len(text))
        if end < len(text):
            space = text.rfind(" ", end - 100, end)
            if space > start:
                end = space
        pieces.append(text[start:end])
        if end >= len(text):
            return pieces
        start = end - overlap


def chunk_document(
    source: Source,
    text: str,
    max_chars: int = 1500,
    overlap: int = 200,
    url: str | None = None,
    counters: dict[str | None, int] | None = None,
) -> list[Chunk]:
    """Pass the same `counters` dict for every file of one source so chunk IDs stay unique."""
    match = _heading_matcher(source)
    sections: list[tuple[str | None, str, list[str]]] = []
    preamble: list[str] = []
    for line in text.splitlines():
        found = match(line)
        if found:
            control_id, heading = found
            # For markdown headings the heading line is the title itself.
            first = line.strip() if source.id_pattern else heading
            sections.append((control_id, heading, [first]))
        elif sections:
            sections[-1][2].append(line)
        else:
            preamble.append(line)

    if not sections:  # no headings at all: treat the whole text as one section
        sections = [(None, source.name, preamble)]

    counters = counters if counters is not None else {}
    chunks: list[Chunk] = []
    for control_id, heading, lines in sections:
        body = "\n".join(lines).strip()
        if not body:
            continue
        for i, piece in enumerate(_windows(body, max_chars, overlap)):
            text_out = piece if i == 0 else f"{lines[0].strip()}\n{piece}"
            n = counters.get(control_id, 0)
            counters[control_id] = n + 1
            chunks.append(
                Chunk(
                    id=f"{source.id}:{control_id or 'sec'}:{n}",
                    source_id=source.id,
                    control_id=control_id,
                    section=heading,
                    text=text_out,
                    url=url or source.url,
                )
            )
    return chunks
