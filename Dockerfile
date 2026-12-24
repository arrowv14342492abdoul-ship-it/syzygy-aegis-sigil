FROM node:22-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY bin ./bin
COPY src ./src
USER node
EXPOSE 8787
ENV PORT=8787
CMD ["node", "bin/aegis-sigil.mjs", "serve"]
