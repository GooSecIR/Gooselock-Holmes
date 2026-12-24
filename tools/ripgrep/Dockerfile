FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ripgrep ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --chmod=755 wrap.sh /tool/wrap.sh
