# ── the binary ──────────────────────────────────────────────────────────────────────────────
# Keep in step with rust-toolchain.toml.
FROM rust:1.98-slim-bookworm@sha256:ff521445a372125ed4f76e1453a1f8098f2d05332d1601d30db1c1f62757e730 AS chef
WORKDIR /src
COPY rust-toolchain.toml ./
RUN cargo install cargo-chef --locked --version 0.1.78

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
RUN cargo build --release --locked --bin vauban

# ── the image ───────────────────────────────────────────────────────────────────────────────
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime

LABEL org.opencontainers.image.source="https://github.com/mongecorp/vauban" \
      org.opencontainers.image.licenses="EUPL-1.2"

RUN apt-get update \
 && apt-get install --no-install-recommends -y ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN useradd --system --uid 65532 --user-group --no-create-home --shell /usr/sbin/nologin vauban

COPY --from=build /src/target/release/vauban /usr/local/bin/vauban

ENV VAUBAN_LISTEN=0.0.0.0:8080

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/vauban"]
CMD ["serve"]
