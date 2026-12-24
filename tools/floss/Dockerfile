FROM debian:trixie-slim AS fetch
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/floss.zip "https://github.com/mandiant/flare-floss/releases/download/v3.2.0/floss-v3.2.0-linux.zip" \
 && mkdir -p /opt/floss && unzip -q /tmp/floss.zip -d /opt/floss && chmod 755 /opt/floss/floss

FROM debian:trixie-slim
COPY --from=fetch /opt/floss /opt/floss
RUN ln -s /opt/floss/floss /usr/local/bin/floss \
 && echo 'app:x:1000:1000:app:/tmp:/bin/bash' >> /etc/passwd \
 && echo 'app:x:1000:' >> /etc/group
COPY --chmod=755 wrap.sh /tool/wrap.sh
