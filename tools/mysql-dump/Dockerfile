FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates mariadb-server mariadb-client \
 && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir pymysql

RUN (getent group 1000 >/dev/null || groupadd -g 1000 app) \
 && (getent passwd 1000 >/dev/null || useradd -u 1000 -g 1000 -m -s /bin/bash app)

COPY --chmod=755 mysql_dump.py /tool/mysql_dump.py
WORKDIR /output
