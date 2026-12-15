# syntax=docker/dockerfile:1

# --- build: resolve dependencies into a virtualenv and fetch the reranker model ---
FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
# Exact versions and hashes from uv.lock (the same set CI tests): a new release upstream
# cannot change the image until the lock is updated in a reviewed PR.
COPY pyproject.toml uv.lock ./
RUN uv export --frozen --no-dev --extra server --no-emit-project -o /tmp/requirements.txt \
 && uv venv /opt/venv \
 && uv pip install --python /opt/venv/bin/python --no-cache --require-hashes -r /tmp/requirements.txt
RUN /opt/venv/bin/python -c "from flashrank import Ranker; [Ranker(model_name=m, cache_dir='/app/models') for m in ('ms-marco-MiniLM-L-12-v2', 'ms-marco-TinyBERT-L-2-v2')]"

# --- runtime: no build tools, non-root, read-only friendly ---
FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH PYTHONPATH=/app/src \
    MODELS_DIR=/app/models DATA_DIR=/app/data
RUN useradd --uid 10001 --create-home app
WORKDIR /app
COPY --from=build /opt/venv /opt/venv
COPY --from=build /app/models /app/models
COPY src ./src
COPY scripts ./scripts
COPY samples ./samples
COPY eval ./eval
COPY sources.yaml publishers.yaml ./
RUN mkdir -p /app/data && chown app /app/data
USER app

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz').status == 200 else 1)"
CMD ["uvicorn", "cra.api.app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
