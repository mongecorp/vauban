#!/usr/bin/env bash
# Every build output `ci` no longer uses, so the Rust cache CI saves stops growing (#153).
set -euo pipefail
live=$(mktemp)
trap 'rm -f "$live"' EXIT
{ cargo clippy --workspace --all-targets --message-format=json -- -D warnings
  cargo check --workspace --all-targets --message-format=json
  cargo test --workspace --no-run --message-format=json
  cargo test -p vauban-composition --test it --no-run --message-format=json
  cargo test --workspace --test budget --no-run --message-format=json
  cargo build --bin vauban --message-format=json
} 2>/dev/null | jq -r '
    (select(.reason == "compiler-artifact") | .filenames[], (.executable // empty)),
    (select(.reason == "build-script-executed") | .out_dir)' \
  | grep -oE '[-/][0-9a-f]{16}([./]|$)' | tr -d './-' | sort -u > "$live"
for unit in target/debug/deps/* target/debug/build/* target/debug/build/*/* target/debug/.fingerprint/*; do
  [[ -e "$unit" ]] || continue
  name=$(basename "$unit")
  if [[ "$name" =~ ^[0-9a-f]{16}$ ]]; then
    hash="$name"
  else
    hash=$(grep -oE '[-][0-9a-f]{16}([.]|$)' <<<"$name" | tr -d '.-' || true)
  fi
  [[ -z "$hash" ]] && continue
  grep -qxF "$hash" "$live" && continue
  rm -rf "$unit"
done
rm -rf target/debug/incremental target/llvm-cov-target
echo "── build units kept: $(find target/debug/deps target/debug/build -mindepth 1 -maxdepth 2 2>/dev/null | wc -l)"
