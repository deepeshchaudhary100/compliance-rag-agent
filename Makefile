PY ?= .venv/bin/python

install:
	uv venv -p 3.12 .venv && uv pip install -p .venv -e ".[dev]"
test:
	$(PY) -m pytest -q
lint:
	$(PY) -m ruff check src tests scripts
fetch:
	$(PY) scripts/fetch_corpus.py
ingest:
	$(PY) scripts/ingest.py
eval:
	$(PY) -m cra.eval.run --out eval/results.md --json-out eval/results.json
	$(PY) scripts/eval_gate.py eval/results.json eval/thresholds.json
run:
	$(PY) -m uvicorn cra.api.app:app --reload --port 8000
.PHONY: install test lint fetch ingest eval run
