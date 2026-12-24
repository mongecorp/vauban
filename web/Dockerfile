# The SPA in its own image — a static bundle behind an unprivileged nginx, no Node.

FROM mirror.gcr.io/library/node:22-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS build
WORKDIR /web

RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY . ./
COPY --from=contract api.d.ts /contract/ts/api.d.ts
RUN pnpm build

FROM mirror.gcr.io/nginxinc/nginx-unprivileged:1.31-alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e

ARG VERSION
ARG COMMIT
LABEL org.opencontainers.image.source="https://github.com/mongecorp/vauban" \
      org.opencontainers.image.licenses="EUPL-1.2" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}"

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /web/dist/vauban-web/browser /usr/share/nginx/html

EXPOSE 8080
