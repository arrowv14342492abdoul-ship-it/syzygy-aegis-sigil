FROM node:22-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY bin ./bin
COPY src ./src
# Persistent server signing seed + registered device keys + revocation list.
RUN mkdir -p /data && chown node:node /data
USER node
EXPOSE 8787
ENV PORT=8787 \
    AEGIS_SIGIL_DATA_DIR=/data
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:${PORT}/health >/dev/null || exit 1
CMD ["node", "bin/aegis-sigil.mjs", "serve"]
