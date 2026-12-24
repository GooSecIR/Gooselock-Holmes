FROM debian:trixie-slim AS fetch
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /opt/eztools \
 && for t in MFTECmd RECmd AmcacheParser PECmd AppCompatCacheParser; do \
      curl -fsSL -o /tmp/$t.zip "https://download.ericzimmermanstools.com/net/$t.zip" \
      && mkdir -p /tmp/$t && unzip -q /tmp/$t.zip -d /tmp/$t \
      && if [ -d /tmp/$t/$t ]; then mv /tmp/$t/$t /opt/eztools/$t; else mv /tmp/$t /opt/eztools/$t; fi; \
    done

FROM mcr.microsoft.com/dotnet/runtime:10.0
COPY --from=fetch /opt/eztools /opt/eztools
