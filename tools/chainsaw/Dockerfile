FROM debian:trixie-slim AS fetch
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/chainsaw.zip "https://github.com/WithSecureOpenSource/chainsaw/releases/download/v2.18.1/chainsaw_all_platforms%2Brules.zip" \
 && mkdir -p /tmp/c && unzip -q /tmp/chainsaw.zip -d /tmp/c \
 && mkdir -p /opt/chainsaw \
 && cp -r /tmp/c/chainsaw/sigma /opt/chainsaw/sigma \
 && cp -r /tmp/c/chainsaw/mappings /opt/chainsaw/mappings \
 && install -m 755 /tmp/c/chainsaw/chainsaw_x86_64-unknown-linux-gnu /opt/chainsaw/chainsaw

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=fetch /opt/chainsaw /opt/chainsaw
RUN ln -s /opt/chainsaw/chainsaw /usr/local/bin/chainsaw
