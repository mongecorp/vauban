#!/usr/bin/env bash
# Setup script of the Claude Code cloud environment Vauban threads run in: paste it into the
# environment's settings at claude.ai/code. It runs as root before each new session.
set -euo pipefail

RUST_TOOLCHAIN=1.100.1 # rust-toolchain.toml
PNPM=11.24.0          # web/package.json
PNPM_SHA256=d1eab2433172661cc36a18ec85fce93f771db1962717329cc01ec9c2824ca24f
SQLX_CLI=0.9.0        # .github/workflows/ci.yml
OASDIFF=1.29.1        # .github/workflows/ci.yml
GITLEAKS=8.30.1
ACTIONLINT=1.7.12     # .github/workflows/ci.yml
ACTIONLINT_SHA256=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
ZIZMOR=1.33.1         # .github/workflows/ci.yml
ZIZMOR_WHEEL=https://files.pythonhosted.org/packages/49/bf/89961bcb9034e7c25af39f6e9d65d37eff9314b49034c2e2bb70ae42d818/zizmor-1.33.1-py3-none-manylinux_2_28_x86_64.whl
ZIZMOR_SHA256=49eb92a95347e7da58c3123e4d5b297dbb6fe8ecc328e9db68df14c08e25e151
HELM=3.22.1           # the GitHub runners'

BIN=/usr/local/bin
GITHUB=https://github.com

if ! command -v rustup >/dev/null; then
  curl --proto '=https' -sSfL https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init -o /tmp/rustup-init
  chmod +x /tmp/rustup-init
  /tmp/rustup-init -y --no-modify-path --default-toolchain none
  export PATH="$HOME/.cargo/bin:$PATH"
fi
rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal --component rustfmt,clippy,llvm-tools

curl --proto '=https' -sSfL "$GITHUB/cargo-bins/cargo-binstall/releases/latest/download/cargo-binstall-x86_64-unknown-linux-musl.tgz" \
  | tar -xz -C "$BIN" cargo-binstall
cargo binstall --no-confirm --install-path "$BIN" just cargo-deny cargo-shear cargo-llvm-cov cargo-watch "sqlx-cli@$SQLX_CLI"

curl --proto '=https' -sSfL "$GITHUB/oasdiff/oasdiff/releases/download/v$OASDIFF/oasdiff_${OASDIFF}_linux_amd64.tar.gz" \
  | tar -xz -C "$BIN" oasdiff
curl --proto '=https' -sSfL "$GITHUB/gitleaks/gitleaks/releases/download/v$GITLEAKS/gitleaks_${GITLEAKS}_linux_x64.tar.gz" \
  | tar -xz -C "$BIN" gitleaks

curl --proto '=https' -sSfL -o /tmp/actionlint.tar.gz \
  "$GITHUB/rhysd/actionlint/releases/download/v$ACTIONLINT/actionlint_${ACTIONLINT}_linux_amd64.tar.gz"
echo "$ACTIONLINT_SHA256  /tmp/actionlint.tar.gz" | sha256sum --check --strict
tar -xzf /tmp/actionlint.tar.gz -C "$BIN" actionlint

curl --proto '=https' -sSfL -o /tmp/zizmor.whl "$ZIZMOR_WHEEL"
echo "$ZIZMOR_SHA256  /tmp/zizmor.whl" | sha256sum --check --strict
unzip -p /tmp/zizmor.whl "zizmor-$ZIZMOR.data/scripts/zizmor" > "$BIN/zizmor"
chmod 755 "$BIN/zizmor"

curl --proto '=https' -sSfL "https://get.helm.sh/helm-v$HELM-linux-amd64.tar.gz" | tar -xz -C "$BIN" --strip-components=1 linux-amd64/helm ||
  echo "helm's download failed: allow get.helm.sh"

curl --proto '=https' -sSfL -o /tmp/pnpm.tgz "https://registry.npmjs.org/pnpm/-/pnpm-$PNPM.tgz"
echo "$PNPM_SHA256  /tmp/pnpm.tgz" | sha256sum --check --strict
mkdir -p /usr/local/lib/pnpm
tar -xzf /tmp/pnpm.tgz -C /usr/local/lib/pnpm --strip-components=1
chmod 755 /usr/local/lib/pnpm/bin/pnpm.mjs
ln -sf /usr/local/lib/pnpm/bin/pnpm.mjs "$BIN/pnpm"

if repo=$(git rev-parse --show-toplevel 2>/dev/null) && [[ -f $repo/web/package.json ]]; then
  git -C "$repo" config core.hooksPath .githooks
  cd "$repo/web"
  pnpm install --frozen-lockfile
  pnpm exec playwright install --with-deps chromium ||
    echo "Playwright's browser download failed: allow cdn.playwright.dev and playwright.download.prss.microsoft.com"
fi
