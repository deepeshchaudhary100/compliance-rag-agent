# ADR 0004: Never commit standard or regulation text

Status: accepted, 2026-12-11

## Context
The knowledge base is built from NIST SP 800-53, PCI DSS, the RBI IT Master Direction and Google Cloud docs. PCI DSS can be downloaded free but not redistributed. ISO 27001 is paid.

## Decision
`sources.yaml` lists each source with its URL and licence. `scripts/fetch_corpus.py` downloads the public ones; PCI DSS is downloaded by hand after accepting its licence. `data/` is gitignored. ISO 27001 text is not used at all; ISO-style questions are answered through NIST SP 800-53, which overlaps it. Test fixtures are written for the tests, not copied.

## Consequences
A fresh clone needs `make fetch` (and the manual PCI download) before `make ingest`. The answers quote short passages with links to the source.
