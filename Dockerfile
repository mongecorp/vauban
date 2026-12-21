# ── the binary ──────────────────────────────────────────────────────────────────────────────
# Keep in step with rust-toolchain.toml.
FROM mirror.gcr.io/library/rust:1.100-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS chef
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
FROM mirror.gcr.io/library/debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime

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
