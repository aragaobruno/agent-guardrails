# syntax=docker/dockerfile:1
FROM node:20-slim AS build
WORKDIR /build

# 1) Build the library
COPY package.json package-lock.json tsconfig.json ./
COPY src ./src
RUN npm ci && npm run build && npm pack && mv aragao-agent-guardrails-*.tgz /tmp/lib.tgz

# 2) Build the server against the packed library
WORKDIR /srv
COPY server/package.json server/tsconfig.json ./
COPY server/src ./src
# Replace the file:.. dependency with the packed tarball for a hermetic install
RUN npm pkg set dependencies.@aragao/agent-guardrails=file:/tmp/lib.tgz \
 && npm install \
 && npx tsc

# 3) Runtime image
FROM node:20-slim AS runtime
WORKDIR /srv
ENV NODE_ENV=production PORT=3000
COPY --from=build /srv/node_modules ./node_modules
COPY --from=build /srv/dist ./dist
COPY --from=build /srv/package.json ./package.json
EXPOSE 3000
# GUARDRAILS_API_KEY provided at runtime (Render env var).
CMD ["node", "dist/index.js"]
