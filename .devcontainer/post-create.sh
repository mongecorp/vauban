#!/usr/bin/env bash
# What the devcontainer's features and Debian do not bring: the gates' other tools at the versions
# .github/workflows/ci.yml installs, web/'s packages, the browser they pin, and the git hooks.
set -euo pipefail

cd "$(dirname "$0")/.."

OASDIFF=1.29.1
GITLEAKS=8.30.1
ACTIONLINT=1.7.12

case "$(uname -m)" in
  x86_64)
    ARCH=amd64 GITLEAKS_ARCH=x64
    OASDIFF_SHA256=541f7c66c933495fceef24eaf5c48aa66c19069f366f7bd0a60a6a4820c5e533
    GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
    ACTIONLINT_SHA256=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
    ;;
  aarch64)
    ARCH=arm64 GITLEAKS_ARCH=arm64
    OASDIFF_SHA256=8bc247f0280f62ca73599265db0d984e853d7df6e714dad6ead85afc7cfc5883
    GITLEAKS_SHA256=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
    ACTIONLINT_SHA256=325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6
    ;;
  *) echo "no release of the gates' tools is pinned for $(uname -m)" >&2; exit 1 ;;
esac

# Installs the program $1 from the release archive at $2, whose SHA-256 is $3.
install_release() {
  local work
  work=$(mktemp -d)
  curl -sSfL --retry 5 --retry-all-errors -o "$work/archive.tar.gz" "https://github.com/$2"
  echo "$3  $work/archive.tar.gz" | sha256sum --check --strict
  tar -xzf "$work/archive.tar.gz" -C "$work" "$1"
  sudo install -m755 "$work/$1" "/usr/local/bin/$1"
  rm -rf "$work"
}

install_release oasdiff \
  "oasdiff/oasdiff/releases/download/v$OASDIFF/oasdiff_${OASDIFF}_linux_$ARCH.tar.gz" "$OASDIFF_SHA256"
install_release gitleaks \
  "gitleaks/gitleaks/releases/download/v$GITLEAKS/gitleaks_${GITLEAKS}_linux_$GITLEAKS_ARCH.tar.gz" "$GITLEAKS_SHA256"
install_release actionlint \
  "rhysd/actionlint/releases/download/v$ACTIONLINT/actionlint_${ACTIONLINT}_linux_$ARCH.tar.gz" "$ACTIONLINT_SHA256"

sudo chmod -R g+w /usr/local/cargo/registry
mkdir -p ~/.docker ~/.kube
npm install --global --ignore-scripts likec4

# CI: a node_modules the host installed is replaced without a prompt nobody could answer here.
(cd web && CI=true pnpm install --frozen-lockfile && pnpm exec playwright install --with-deps chromium)

just hooks
