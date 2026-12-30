FROM debian:trixie-slim AS fetch
RUN apt-get update && apt-get install -y --no-install-recommends unzip ca-certificates && rm -rf /var/lib/apt/lists/*
COPY thor-lite-linux_11.0.0.zip /tmp/thor.zip
RUN mkdir -p /opt/thor && unzip -q /tmp/thor.zip -d /opt/thor && chmod 755 /opt/thor/thor-lite-linux-64 /opt/thor/thor-lite-util

FROM python:3.12-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "dissect.target[full]"
COPY --from=fetch /opt/thor /opt/thor
COPY --chmod=755 extract_image.py /tool/extract_image.py
COPY --chmod=755 thor_wrap.sh /tool/thor_wrap.sh
WORKDIR /opt/thor
ENTRYPOINT ["/tool/thor_wrap.sh"]
