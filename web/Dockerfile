# The SPA in its own image — a static bundle behind an unprivileged nginx, no Node.

FROM node:22-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS build
WORKDIR /web

RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY . ./
COPY --from=contract api.d.ts /contract/ts/api.d.ts
RUN pnpm build

FROM nginxinc/nginx-unprivileged:1.29-alpine@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6

LABEL org.opencontainers.image.source="https://github.com/mongecorp/vauban" \
      org.opencontainers.image.licenses="EUPL-1.2"

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /web/dist/vauban-web/browser /usr/share/nginx/html

EXPOSE 8080
