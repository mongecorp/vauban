# The SPA in its own image — a static bundle behind an unprivileged nginx, no Node.

FROM mirror.gcr.io/library/node:25-slim@sha256:81db02c4b671288a03915da9534dbd54f96d0e7c24d80ccc54f5b36b2e684370 AS build
WORKDIR /web

RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY . ./
COPY --from=contract api.d.ts /contract/ts/api.d.ts
RUN pnpm build

FROM mirror.gcr.io/nginxinc/nginx-unprivileged:1.31-alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e

LABEL org.opencontainers.image.source="https://github.com/mongecorp/vauban" \
      org.opencontainers.image.licenses="EUPL-1.2"

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /web/dist/vauban-web/browser /usr/share/nginx/html

EXPOSE 8080
