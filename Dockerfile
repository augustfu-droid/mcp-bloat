FROM node:24-alpine
WORKDIR /app
COPY package.json LICENSE README.md ./
COPY bin ./bin
COPY src ./src
ENTRYPOINT ["node", "/app/bin/mcp-bloat.mjs", "mcp"]
