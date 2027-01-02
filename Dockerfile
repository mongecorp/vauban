# ── the binary ──────────────────────────────────────────────────────────────────────────────
# Keep in step with rust-toolchain.toml.
FROM mirror.gcr.io/library/rust:1.100.1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS chef
WORKDIR /src
COPY rust-toolchain.toml ./
RUN cargo install cargo-chef@0.1.78 cargo-auditable@0.7.8 --locked

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
ENV SQLX_OFFLINE=true

COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json --bin vauban

COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY migrations/ migrations/
COPY .sqlx/ .sqlx/
ARG VERSION
ARG COMMIT
RUN VAUBAN_BUILD="${VERSION:+${VERSION} (commit ${COMMIT})}" cargo auditable build --release --locked --bin vauban

# What the binary reads of a system: whom to trust, and where to write.
RUN install -D -m 644 -t /parts/etc/ssl/certs /etc/ssl/certs/ca-certificates.crt && install -d -m 1777 /parts/tmp

# ── the image: the static binary, and nothing to run a command with ───────────────────────────
FROM scratch AS production

ARG VERSION
ARG COMMIT
LABEL org.opencontainers.image.source="https://github.com/mongecorp/vauban" \
      org.opencontainers.image.licenses="EUPL-1.2" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}"

COPY --from=build /parts /
COPY --from=build /src/target/release/vauban /usr/local/bin/vauban

# Freed memory goes back to the system at once: kept a second, as by default, that of large npm
# documents adds up past the container's limit. Huge pages are off for the same reason: memory in them
# is only given back 2 MiB at a time.
ENV PATH=/usr/local/bin VAUBAN_LISTEN=0.0.0.0:8080 MIMALLOC_PURGE_DELAY=0 MIMALLOC_ALLOW_THP=0

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/vauban"]
CMD ["serve"]

# ── the same, with a shell and tools to look into a pod ───────────────────────────────────────
FROM mirror.gcr.io/library/alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS tools
ARG COMMIT
RUN apk upgrade --no-cache && apk add --no-cache bind-tools curl openssl

FROM production AS debug
COPY --from=tools / /
ENV PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# What is built when no target is named.
FROM production
