FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PULSEREGISTRY_DB_PATH=/data/pulseregistry.db \
    PULSEREGISTRY_BLOB_DIR=/data/blobs \
    PULSEREGISTRY_HOST=0.0.0.0 \
    PULSEREGISTRY_PORT=8090

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY pulseregistry ./pulseregistry

RUN pip install --no-cache-dir -e . && mkdir -p /data/blobs

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/healthz')"

CMD ["pulseregistry"]
