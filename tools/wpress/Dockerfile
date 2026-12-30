FROM node:20-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends bzip2 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --chmod=755 vendor/wpress-explorer /opt/wpress-explorer
COPY --chmod=755 wpress_wrap.sh /tool/wpress_wrap.sh
COPY LICENSE /licenses/wpress/NOTICE
COPY GPL-3.0.txt /licenses/wpress/LICENSE
COPY THIRD_PARTY_NOTICES.md /licenses/wpress/THIRD_PARTY_NOTICES.md
WORKDIR /opt/wpress-explorer
USER 1000:1000
