#!/usr/bin/env bash
# npm, pnpm and yarn, classic and berry, each publish a package to Vauban and install it again
# unmodified: their own commands and configuration, a Vauban token, versions pinned by corepack to
# their content. Real installs use TLS: the plain HTTP berry is let use here is the test's alone.

set -euo pipefail

cd "$(dirname "$0")/../.."

PORT="${VAUBAN_NPM_CLIENTS_PORT:-18083}"
PRINCIPAL="npm-clients-$(date +%s)"
REPOSITORY="clients/npm-$(date +%s)"
CLIENTS=(npm pnpm yarn-classic yarn-berry)
source tests/support/serve.sh

# The clients, pinned to their content, which corepack checks once it has fetched them; berry is
# fetched from the npm registry, as the rest are.
declare -A PACKAGE_MANAGER=(
  [pnpm]="pnpm@10.28.0+sha512.05df71d1421f21399e053fde567cea34d446fa02c76571441bfc1c7956e98e363088982d940465fd34480d4d90a0668bc12362f8aa88000a64e83d0b0e47be48"
  [yarn-classic]="yarn@1.22.22+sha512.a6b2f7906b721bba3d67d4aff083df04dad64c399707841b7acf00f6b133b7ac24255f2652fa22ae3534329dc6180534e98d17432037ff6fd140556e2bb3137e"
  [yarn-berry]="yarn@4.6.0+sha512.5383cc12567a95f1d668fbe762dfe0075c595b4bfff433be478dbbe24e05251a8e8c3eb992a986667c1d53b6c3a9c85b8398c35a960587fbd9fa3a0915406728"
)
export COREPACK_ENABLE_DOWNLOAD_PROMPT=0
export COREPACK_NPM_REGISTRY="${COREPACK_NPM_REGISTRY:-https://registry.npmjs.org}"
export COREPACK_HOME="${COREPACK_HOME:-${HOME}/.cache/node/corepack}"

# npm is the one node 22 ships, unmodified.
echo "node $(node --version), npm $(npm --version)"
if [[ "$(node --version)" != v22.* ]]; then
  echo "npm-clients needs node 22" >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'stop_vauban; rm -rf "${WORK}"' EXIT

echo "→ serving on 127.0.0.1:${PORT}"
serve_vauban "${PORT}" "${REPOSITORY};ecosystem=npm;read=${PRINCIPAL};write=${PRINCIPAL}"
TOKEN="$(mint_token)"
REGISTRY="${BASE}/npm/${REPOSITORY}/"
MARK="published-$(date +%s%N)"

# Runs `client` with its arguments, in its own home so no person's configuration reaches it.
run() {
  local client="$1"
  shift
  local home="${WORK}/home-${client}"
  mkdir -p "${home}"
  case "${client}" in
    npm) HOME="${home}" npm_config_cache="${home}/cache" npm "$@" ;;
    pnpm) HOME="${home}" npm_config_store_dir="${home}/store" corepack pnpm "$@" ;;
    yarn-classic) HOME="${home}" YARN_CACHE_FOLDER="${home}/cache" corepack yarn "$@" ;;
    yarn-berry) HOME="${home}" corepack yarn "$@" ;;
  esac
}

# A project's package.json: its name, what it depends on, and the client it is worked with.
project() {
  local client="$1" fields="$2" directory="$3"
  local manager="${PACKAGE_MANAGER[${client}]:-}"
  if [ -n "${manager}" ]; then
    fields="${fields},\"packageManager\":\"${manager}\""
  fi
  printf '{%s}\n' "${fields}" >"${directory}/package.json"
}

# The configuration each client reads its registry and token from, written into `directory`.
configure() {
  local client="$1" directory="$2"
  if [ "${client}" = yarn-berry ]; then
    cat >"${directory}/.yarnrc.yml" <<YARNRC
enableGlobalCache: false
enableImmutableInstalls: false
enableTelemetry: false
nodeLinker: node-modules
unsafeHttpWhitelist: ["127.0.0.1"]
npmScopes:
  clients:
    npmRegistryServer: "${REGISTRY}"
    npmPublishRegistry: "${REGISTRY}"
    npmAuthToken: "${TOKEN}"
    npmAlwaysAuth: true
YARNRC
    touch "${directory}/yarn.lock"
  else
    cat >"${directory}/.npmrc" <<NPMRC
@clients:registry=${REGISTRY}
//127.0.0.1:${PORT}/npm/${REPOSITORY}/:_authToken=${TOKEN}
NPMRC
  fi
}

publish() {
  local client="$1" package="$2"
  local directory="${WORK}/${client}-publishes-${package##*/}"
  mkdir -p "${directory}"
  project "${client}" "\"name\":\"${package}\",\"version\":\"1.0.0\",\"main\":\"index.js\"" "${directory}"
  printf 'module.exports = "%s %s";\n' "${client}" "${MARK}" >"${directory}/index.js"
  configure "${client}" "${directory}"
  case "${client}" in
    npm) (cd "${directory}" && run "${client}" publish) ;;
    pnpm) (cd "${directory}" && run "${client}" publish --no-git-checks) ;;
    yarn-classic) (cd "${directory}" && run "${client}" publish --non-interactive) ;;
    yarn-berry) (cd "${directory}" && run "${client}" install && run "${client}" npm publish) ;;
  esac
}

# Installs `package`, as `publisher` published it, with `client` into a project of its own.
install() {
  local client="$1" package="$2" publisher="$3"
  local directory="${WORK}/${client}-installs-${publisher}"
  mkdir -p "${directory}"
  project "${client}" "\"name\":\"consumer\",\"private\":true,\"dependencies\":{\"${package}\":\"1.0.0\"}" \
    "${directory}"
  configure "${client}" "${directory}"
  (cd "${directory}" && run "${client}" install)
  grep -q "${publisher} ${MARK}" "${directory}/node_modules/${package}/index.js"
  locked "${client}" "${package}" "${directory}"
}

# Whether the lockfile `client` wrote locks `package` as Vauban serves it: the integrity Vauban
# lists for it, which npm, pnpm and yarn classic keep; berry keeps its own archive's checksum, so
# what it resolved is what it locks.
locked() {
  local client="$1" package="$2" directory="$3"
  if [ "${client}" = yarn-berry ]; then
    grep -qF "\"${package}@npm:1.0.0\"" "${directory}/yarn.lock"
    return
  fi
  local integrity
  integrity="$(served_integrity "${package}")" && [ -n "${integrity}" ] || return 1
  case "${client}" in
    npm) grep -qF "${integrity}" "${directory}/package-lock.json" ;;
    pnpm) grep -qF "${integrity}" "${directory}/pnpm-lock.yaml" ;;
    yarn-classic) grep -qF "${integrity}" "${directory}/yarn.lock" ;;
  esac
}

# The integrity Vauban lists for `package` at 1.0.0.
served_integrity() {
  curl -sf -H "authorization: Bearer ${TOKEN}" "${REGISTRY}${1/\//%2f}" \
    | jq -er '.versions["1.0.0"].dist.integrity'
}

failed=0
# The advisories this run files against a package of its own, through the mirror a feed sync reads.
FEED="npm-clients"
ADVISORY="VAUBAN-NPM-CLIENTS-$(date +%s)"
AUDITED="@clients/audited-$(date +%s)"

# An OSV record of `id` against `AUDITED` below 1.0.1, with `rest` of its fields.
record() {
  local id="$1" rest="$2"
  printf '{"id":"%s","modified":"2026-12-01T00:00:00Z","summary":"%s pads too far","affected":[{"package":{"ecosystem":"npm","name":"%s"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]%s}\n' \
    "${id}" "${id}" "${AUDITED}" "${rest}"
}

# Files `ADVISORY`, rated, and `ADVISORY`-UNRATED, as a feed sync keeps them.
file_advisories() {
  local records="${WORK}/records" feed="${WORK}/mirror/${FEED}"
  mkdir -p "${records}" "${feed}"
  record "${ADVISORY}" ',"database_specific":{"severity":"HIGH"}' >"${records}/${ADVISORY}.json"
  record "${ADVISORY}-UNRATED" '' >"${records}/${ADVISORY}-UNRATED.json"
  zip -qj "${feed}/all.zip" "${records}"/*.json
  VAUBAN_ADVISORY_FEEDS="${FEED}" VAUBAN_ADVISORY_MIRROR="${WORK}/mirror" ./target/debug/vauban maintain
}

# A project installing `package` with npm, its every request to Vauban.
audited_project() {
  local package="$1" directory="$2"
  mkdir -p "${directory}"
  project npm "\"name\":\"audited\",\"private\":true,\"dependencies\":{\"${package}\":\"1.0.0\"}" \
    "${directory}"
  configure npm "${directory}"
  echo "registry=${REGISTRY}" >>"${directory}/.npmrc"
  (cd "${directory}" && run npm install)
}

# npm audit names both advisories filed against what it installed, by Vauban's id and title.
audit_reports_the_advisories() {
  local directory="${WORK}/npm-audits-${AUDITED##*/}"
  publish npm "${AUDITED}"
  audited_project "${AUDITED}" "${directory}"
  file_advisories
  (cd "${directory}" && run npm audit --json) >"${WORK}/audit.json" && return 1
  cat "${WORK}/audit.json"
  for id in "${ADVISORY}" "${ADVISORY}-UNRATED"; do
    jq -e --arg package "${AUDITED}" --arg id "${id}" '.vulnerabilities[$package].via[]
      | select(type == "object" and .source == $id and .title == "\($id) pads too far")' \
      "${WORK}/audit.json"
  done
}

# npm audit passes a tree no advisory names.
audit_passes_a_clean_tree() {
  local directory="${WORK}/npm-audits-pnpm-pad"
  audited_project "@clients/pnpm-pad" "${directory}"
  (cd "${directory}" && run npm audit)
}

check() {
  local said="$1" name="$2"
  shift 2
  if "$@" >"${said}" 2>&1; then
    echo "ok   ${name}"
  else
    echo "FAIL ${name}"
    sed 's/^/     /' "${said}"
    failed=1
  fi
}

for client in "${CLIENTS[@]}"; do
  package="@clients/${client}-pad"
  check "${WORK}/${client}-publish.log" "${client} publishes ${package} to Vauban" \
    publish "${client}" "${package}"
  check "${WORK}/${client}-install.log" "${client} installs ${package} from Vauban, as published" \
    install "${client}" "${package}" "${client}"
done
check "${WORK}/npm-installs-pnpm.log" "npm installs @clients/pnpm-pad from Vauban, as pnpm published it" \
  install npm "@clients/pnpm-pad" pnpm
check "${WORK}/npm-audits.log" "npm audit reports the advisories Vauban files against what it installed" \
  audit_reports_the_advisories
check "${WORK}/npm-audits-clean.log" "npm audit passes a tree no advisory names" \
  audit_passes_a_clean_tree

exit "${failed}"
