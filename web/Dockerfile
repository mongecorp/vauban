# The SPA in its own image — a static bundle behind an unprivileged nginx, no Node.

FROM mirror.gcr.io/library/node:22-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS build
WORKDIR /web

RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY . ./
COPY --from=contract api.d.ts /contract/ts/api.d.ts
RUN pnpm build

# ── nginx, taken out of its distribution ──────────────────────────────────────────────────────
FROM mirror.gcr.io/nginxinc/nginx-unprivileged:1.31-alpine-slim@sha256:a8cb0f33d51fa107c96fd2bd3a71aaf564ec131e9d2bdf8700944f0ed8b170d7 AS nginx

ARG COMMIT
USER root
# After COMMIT, so that each commit takes the fixes published since the base image was built.
RUN apk upgrade --no-cache
# With its libraries and their records in the package database, which scanners read.
RUN packages="alpine-release libcrypto3 libssl3 musl nginx pcre2 zlib" \
 && install -d /parts/lib/apk/db && install -d -m 1777 /parts/tmp \
 && apk info -qL $packages | grep -vE '^$|^etc/(conf|init|logrotate)\.d/|nginx-debug$' | tar -c -C / -T - etc/apk var/log/nginx | tar -x -C /parts \
 && awk -v RS= -v ORS='\n\n' "/\nP:(${packages// /|})\n/" /lib/apk/db/installed > /parts/lib/apk/db/installed

# ── the image: nginx, the SPA, and nothing to run a command with ──────────────────────────────
FROM scratch AS production

ARG VERSION
ARG COMMIT
LABEL org.opencontainers.image.source="https://github.com/mongecorp/vauban" \
      org.opencontainers.image.licenses="EUPL-1.2" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}"

COPY --from=nginx /parts /
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /web/dist/vauban-web/browser /usr/share/nginx/html

ENV PATH=/usr/sbin

USER 101
EXPOSE 8080
STOPSIGNAL SIGQUIT
ENTRYPOINT ["/usr/sbin/nginx", "-g", "daemon off;"]

# ── the same, with a shell and tools to look into a pod ───────────────────────────────────────
FROM nginx AS tools
RUN apk add --no-cache bind-tools curl openssl && rm -r /etc/nginx/conf.d/* /usr/share/nginx/html/*

FROM production AS debug
COPY --from=tools / /
ENV PATH=/usr/sbin:/usr/bin:/sbin:/bin

# What is built when no target is named.
FROM production
