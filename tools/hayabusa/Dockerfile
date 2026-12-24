FROM debian:trixie-slim AS fetch
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/hayabusa.zip "https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.2/hayabusa-4.5.2-lin-x64-musl.zip" \
 && mkdir -p /opt/hayabusa && unzip -q /tmp/hayabusa.zip -d /opt/hayabusa \
 && mv /opt/hayabusa/hayabusa-4.5.2-lin-x64-musl /opt/hayabusa/hayabusa \
 && chmod 755 /opt/hayabusa/hayabusa

FROM debian:trixie-slim
COPY --from=fetch /opt/hayabusa /opt/hayabusa
RUN ln -s /opt/hayabusa/hayabusa /usr/local/bin/hayabusa
