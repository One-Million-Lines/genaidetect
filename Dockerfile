# genaidetect API service image.
#
# Builds a lean image that serves the HTTP API. The C2PA extra is omitted from the
# default build because the Rust-backed binding is heavier to compile; add it with
#   pip install "genaidetect[c2pa]"
# in a derived image (plus build tooling) if you need Content Credentials
# validation server-side.
FROM python:3.12-slim AS build

WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src

RUN pip install --no-cache-dir build && python -m build --wheel

FROM python:3.12-slim

# Run as a non-root user (untrusted input, defense in depth).
RUN useradd --create-home --uid 10001 app
WORKDIR /app

COPY --from=build /app/dist/*.whl /tmp/
RUN WHEEL="$(ls /tmp/*.whl)" && \
    pip install --no-cache-dir "${WHEEL}[server,providers,yaml]" && \
    rm -f /tmp/*.whl

USER app
EXPOSE 8080
ENV GENAIDETECT_SERVER__BIND=0.0.0.0 GENAIDETECT_SERVER__PORT=8080

# Liveness: the API exposes /health/live (no external calls).
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/health/live').status==200 else 1)"

CMD ["uvicorn", "genaidetect.api.app:app", "--host", "0.0.0.0", "--port", "8080"]
