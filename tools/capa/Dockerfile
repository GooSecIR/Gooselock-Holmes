FROM debian:trixie-slim AS fetch
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/rules.zip "https://codeload.github.com/mandiant/capa-rules/zip/refs/heads/master" \
 && unzip -q /tmp/rules.zip -d /opt \
 && mv /opt/capa-rules-master /opt/capa-rules

FROM python:3.12-slim-trixie
ENV PYTHONDONTWRITEBYTECODE=1
COPY --from=fetch /opt/capa-rules /opt/capa-rules
RUN pip install --no-cache-dir flare-capa
RUN echo 'app:x:1000:1000:app:/tmp:/bin/bash' >> /etc/passwd && echo 'app:x:1000:' >> /etc/group
COPY --chmod=755 wrap.sh /tool/wrap.sh
