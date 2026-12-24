FROM node:24-trixie-slim
WORKDIR /opt/cyberchef
RUN npm init -y >/dev/null 2>&1 \
 && npm install cyberchef terser --ignore-scripts --no-audit --no-fund \
 && mkdir -p node_modules/cyberchef/node_modules \
 && ln -sfn ../../crypto-api node_modules/cyberchef/node_modules/crypto-api \
 && cd node_modules/cyberchef \
 && node src/core/config/scripts/fixCryptoApiImports.mjs \
 && rm -rf /root/.npm /tmp/npm*
COPY tool.mjs /opt/cyberchef/tool.mjs
CMD ["node", "/opt/cyberchef/tool.mjs"]
