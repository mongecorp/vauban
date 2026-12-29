# ── the binary ──────────────────────────────────────────────────────────────────────────────
# Keep in step with rust-toolchain.toml.
FROM mirror.gcr.io/library/rust:1.100.1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS chef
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
ARG VERSION
ARG COMMIT
RUN VAUBAN_BUILD="${VERSION:+${VERSION} (commit ${COMMIT})}" cargo build --release --locked --bin vauban

# ── the image ───────────────────────────────────────────────────────────────────────────────
FROM mirror.gcr.io/library/debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime

ARG VERSION
ARG COMMIT
LABEL org.opencontainers.image.source="https://github.com/mongecorp/vauban" \
      org.opencontainers.image.licenses="EUPL-1.2" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}"

# After COMMIT, so that each commit takes the fixes published since the base image was built.
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install --no-install-recommends -y ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN useradd --system --uid 65532 --user-group --no-create-home --shell /usr/sbin/nologin vauban

COPY --from=build /src/target/release/vauban /usr/local/bin/vauban

ENV VAUBAN_LISTEN=0.0.0.0:8080

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/vauban"]
CMD ["serve"]
