#!/usr/bin/env bash
# Setup script of the Claude Code cloud environment Vauban threads run in: paste it into the
# environment's settings at claude.ai/code. It runs as root before each new session.
set -euo pipefail

RUST_TOOLCHAIN=1.100.0 # rust-toolchain.toml
PNPM=11.24.0          # web/package.json
SQLX_CLI=0.9.0        # .github/workflows/ci.yml
OASDIFF=1.29.1        # .github/workflows/ci.yml
GITLEAKS=8.30.1
HELM=3.22.1           # the GitHub runners'

BIN=/usr/local/bin
GITHUB=https://github.com

if ! command -v rustup >/dev/null; then
  curl -sSfL https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init -o /tmp/rustup-init
  chmod +x /tmp/rustup-init
  /tmp/rustup-init -y --no-modify-path --default-toolchain none
  export PATH="$HOME/.cargo/bin:$PATH"
fi
rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal --component rustfmt,clippy

curl -sSfL "$GITHUB/cargo-bins/cargo-binstall/releases/latest/download/cargo-binstall-x86_64-unknown-linux-musl.tgz" \
  | tar -xz -C "$BIN" cargo-binstall
cargo binstall --no-confirm --install-path "$BIN" just cargo-deny cargo-watch "sqlx-cli@$SQLX_CLI"

curl -sSfL "$GITHUB/oasdiff/oasdiff/releases/download/v$OASDIFF/oasdiff_${OASDIFF}_linux_amd64.tar.gz" \
  | tar -xz -C "$BIN" oasdiff
curl -sSfL "$GITHUB/gitleaks/gitleaks/releases/download/v$GITLEAKS/gitleaks_${GITLEAKS}_linux_x64.tar.gz" \
  | tar -xz -C "$BIN" gitleaks

curl -sSfL "https://get.helm.sh/helm-v$HELM-linux-amd64.tar.gz" | tar -xz -C "$BIN" --strip-components=1 linux-amd64/helm ||
  echo "helm's download failed: allow get.helm.sh"

npm install --global "pnpm@$PNPM"

if repo=$(git rev-parse --show-toplevel 2>/dev/null) && [[ -f $repo/web/package.json ]]; then
  git -C "$repo" config core.hooksPath .githooks
  cd "$repo/web"
  pnpm install --frozen-lockfile
  pnpm exec playwright install --with-deps chromium ||
    echo "Playwright's browser download failed: allow cdn.playwright.dev and playwright.download.prss.microsoft.com"
fi
