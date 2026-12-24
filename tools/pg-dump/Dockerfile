FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates postgresql postgresql-client \
 && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir psycopg2-binary

RUN (getent group 1000 >/dev/null || groupadd -g 1000 app) \
 && (getent passwd 1000 >/dev/null || useradd -u 1000 -g 1000 -m -s /bin/bash app)

COPY --chmod=755 pg_dump.py /tool/pg_dump.py
WORKDIR /output
