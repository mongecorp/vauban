# ── the SPA ─────────────────────────────────────────────────────────────────────────────────
FROM node:22-slim AS web
WORKDIR /web

RUN corepack enable
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

# ── the binary ──────────────────────────────────────────────────────────────────────────────
# Keep in step with rust-toolchain.toml.
FROM rust:1.98-slim-bookworm AS build
WORKDIR /src

ENV SQLX_OFFLINE=true

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
COPY migrations/ migrations/
RUN cargo build --release --locked --bin vauban

# ── the image ───────────────────────────────────────────────────────────────────────────────
FROM debian:bookworm-slim AS runtime

LABEL org.opencontainers.image.source="https://github.com/mongecorp/vauban" \
      org.opencontainers.image.licenses="EUPL-1.2"

RUN apt-get update \
 && apt-get install --no-install-recommends -y ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN useradd --system --uid 65532 --user-group --no-create-home --shell /usr/sbin/nologin vauban

COPY --from=build /src/target/release/vauban /usr/local/bin/vauban
COPY --from=web   /web/dist/vauban-web/browser /srv/vauban/ui

ENV VAUBAN_STATIC_DIR=/srv/vauban/ui \
    VAUBAN_LISTEN=0.0.0.0:8080

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/vauban"]
CMD ["serve"]
