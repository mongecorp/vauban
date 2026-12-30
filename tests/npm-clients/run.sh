#!/usr/bin/env bash
# npm, pnpm and yarn, classic and berry, each publish a package to Vauban and install it again
# unmodified: their own commands and configuration, a Vauban token, versions pinned by corepack to
# their content. npm, pnpm 11 and 12 and yarn berry then audit what they installed. Without an
# account, each installs from a public repository and is refused a private one. Real installs use
# TLS: the plain HTTP berry is let use here is the test's alone.

set -euo pipefail

cd "$(dirname "$0")/../.."

PORT="${VAUBAN_NPM_CLIENTS_PORT:-18083}"
PRINCIPAL="npm-clients-$(date +%s)"
REPOSITORY="clients/npm-$(date +%s)"
PUBLIC="clients/npm-public-$(date +%s)"
PUBLIC_VIRTUAL="clients/npm-public-all-$(date +%s)"
CLIENTS=(npm pnpm yarn-classic yarn-berry)
AUDITORS=(npm pnpm-11 pnpm-12 yarn-berry)
source tests/support/serve.sh

# The clients, pinned to their content, which corepack checks once it has fetched them; berry is
# fetched from the npm registry, as the rest are.
declare -A PACKAGE_MANAGER=(
  [pnpm]="pnpm@10.28.0+sha512.05df71d1421f21399e053fde567cea34d446fa02c76571441bfc1c7956e98e363088982d940465fd34480d4d90a0668bc12362f8aa88000a64e83d0b0e47be48"
  [yarn-classic]="yarn@1.22.22+sha512.a6b2f7906b721bba3d67d4aff083df04dad64c399707841b7acf00f6b133b7ac24255f2652fa22ae3534329dc6180534e98d17432037ff6fd140556e2bb3137e"
  [yarn-berry]="yarn@4.6.0+sha512.5383cc12567a95f1d668fbe762dfe0075c595b4bfff433be478dbbe24e05251a8e8c3eb992a986667c1d53b6c3a9c85b8398c35a960587fbd9fa3a0915406728"
  [pnpm-11]="pnpm@11.29.1+sha512.c13adfdbf6ba9addb9714ca4dc9538819d49c16ed3f142ff1d509c259df825378f6884aa6c673b0c67ded5d08e7ca5e052393a4d638f72ef3981472989836c73"
  [pnpm-12]="pnpm@12.30.1+sha512.d097715d3b7b03933428fe0674dbcebd8feba73d08a05d9e0280138846b4aefecf56d8bf809fca0cd7e7362f28e16cb5fdd5fcd9effd5b44269da9895d4ac7a9"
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
DECLARED=(
  "${REPOSITORY};ecosystem=npm;read=${PRINCIPAL};write=${PRINCIPAL}"
  "${PUBLIC};ecosystem=npm;anonymous-read;write=${PRINCIPAL}"
  "${PUBLIC_VIRTUAL}=[${PUBLIC}+${REPOSITORY}];ecosystem=npm;anonymous-read"
)
serve_vauban "${PORT}" "$(IFS=,; echo "${DECLARED[*]}")"
TOKEN="$(mint_token)"
REGISTRY="${BASE}/npm/${REPOSITORY}/"
MARK="published-$(date +%s%N)"

# Runs `client` with its arguments, in its own home so no person's configuration reaches it.
run() {
  local client="$1"
  shift
  local home="${HOMES:-${WORK}}/home-${client}"
  mkdir -p "${home}"
  case "${client}" in
    npm) HOME="${home}" npm_config_cache="${home}/cache" npm "$@" ;;
    pnpm | pnpm-11 | pnpm-12) HOME="${home}" npm_config_store_dir="${home}/store" corepack pnpm "$@" ;;
    yarn-classic) HOME="${home}" YARN_CACHE_FOLDER="${home}/cache" corepack yarn "$@" ;;
    yarn-berry) HOME="${home}" corepack yarn "$@" ;;
  esac
}

# A project's package.json: its name, what it depends on, and the client it is worked with.
project() {
  local client="$1" fields="$2" directory="$3"
  local manager="${PACKAGE_MANAGER[${client}]:-}"
  if [[ -n "${manager}" ]]; then
    fields="${fields},\"packageManager\":\"${manager}\""
  fi
  printf '{%s}\n' "${fields}" >"${directory}/package.json"
}

# The configuration each client reads its registry and token from, written into `directory`.
configure() {
  local client="$1" directory="$2" registry="${3:-${REGISTRY}}"
  if [[ "${client}" = yarn-berry ]]; then
    cat >"${directory}/.yarnrc.yml" <<YARNRC
enableGlobalCache: false
enableImmutableInstalls: false
enableTelemetry: false
nodeLinker: node-modules
unsafeHttpWhitelist: ["127.0.0.1"]
npmScopes:
  clients:
    npmRegistryServer: "${registry}"
    npmPublishRegistry: "${registry}"
    npmAuthToken: "${TOKEN}"
    npmAlwaysAuth: true
YARNRC
    touch "${directory}/yarn.lock"
  else
    cat >"${directory}/.npmrc" <<NPMRC
@clients:registry=${registry}
${registry#http:}:_authToken=${TOKEN}
NPMRC
  fi
}

# The configuration of a client that has no account: the registry alone.
configure_without_account() {
  local client="$1" directory="$2" registry="$3"
  configure "${client}" "${directory}" "${registry}"
  sed -i -E '/_authToken=|npmAuthToken:|npmAlwaysAuth:/d' "${directory}"/.*rc*
}

# How each client says its registry answered 401, and 404.
declare -A UNAUTHORIZED=(
  [npm]="code E401" [pnpm]="ERR_PNPM_FETCH_401" [yarn-classic]=": Unauthorized" [yarn-berry]="YN0041"
)
declare -A NOT_FOUND=(
  [npm]="code E404" [pnpm]="ERR_PNPM_FETCH_404" [yarn-classic]=": Not found" [yarn-berry]="Response Code: 404"
)

publish() {
  local client="$1" package="$2" registry="${3:-${REGISTRY}}"
  local directory="${WORK}/${client}-publishes-${package##*/}"
  mkdir -p "${directory}"
  project "${client}" "\"name\":\"${package}\",\"version\":\"1.0.0\",\"main\":\"index.js\"" "${directory}"
  printf 'module.exports = "%s %s";\n' "${client}" "${MARK}" >"${directory}/index.js"
  configure "${client}" "${directory}" "${registry}"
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

# Installs `package` from `repository` with `client`, which has no account and a home no token or
# cached package ever reached.
install_without_account() {
  local client="$1" package="$2" repository="$3"
  local directory="${WORK}/visitors/${client}-${repository##*/}-${package##*/}"
  mkdir -p "${directory}"
  project "${client}" "\"name\":\"visitor\",\"private\":true,\"dependencies\":{\"${package}\":\"1.0.0\"}" \
    "${directory}"
  configure_without_account "${client}" "${directory}" "${BASE}/npm/${repository}/"
  (cd "${directory}" && HOMES="${WORK}/visitors" run "${client}" install)
  grep -q "${MARK}" "${directory}/node_modules/${package}/index.js"
}

# `client`, without an account, fails to install `package` from `repository`, saying `reason`.
install_without_account_fails() {
  local client="$1" package="$2" repository="$3" reason="$4"
  local said="${WORK}/visitors-${client}-${repository##*/}.log"
  install_without_account "${client}" "${package}" "${repository}" >"${said}" 2>&1 && return 1
  cat "${said}"
  grep -qF "${reason}" "${said}"
}

# The status Vauban answers to the publication in `file`, put to the public repository.
put_publication() {
  local file="$1"
  shift
  curl -sS -o /dev/stderr -w '%{http_code}' -X PUT -H 'content-type: application/json' \
    --data-binary "@${file}" "$@" "${BASE}/npm/${PUBLIC}/@clients%2fvisitor-pad"
}

# Every client stops before it publishes without a token, so the publication npm would send is put
# with curl: refused without an account, taken with one.
publish_without_account_is_refused() {
  local directory="${WORK}/visitors/publishes" tarball
  mkdir -p "${directory}"
  project npm '"name":"@clients/visitor-pad","version":"1.0.0"' "${directory}"
  tarball="${directory}/$(cd "${directory}" && HOMES="${WORK}/visitors" run npm pack --silent)"
  jq -n --arg data "$(base64 -w0 "${tarball}")" --argjson length "$(stat -c %s "${tarball}")" \
    --arg integrity "sha512-$(openssl dgst -sha512 -binary "${tarball}" | base64 -w0)" \
    '{name: "@clients/visitor-pad",
      versions: {"1.0.0": {name: "@clients/visitor-pad", version: "1.0.0", dist: {integrity: $integrity}}},
      _attachments: {"@clients/visitor-pad-1.0.0.tgz": {data: $data, length: $length}}}' \
    >"${directory}/publication.json"
  [[ "$(put_publication "${directory}/publication.json")" = "401" ]] || return 1
  [[ "$(put_publication "${directory}/publication.json" -H "authorization: Bearer ${TOKEN}")" = "201" ]]
}

# Whether the lockfile `client` wrote locks `package` as Vauban serves it: the integrity Vauban
# lists for it, which npm, pnpm and yarn classic keep; berry keeps its own archive's checksum, so
# what it resolved is what it locks.
locked() {
  local client="$1" package="$2" directory="$3"
  if [[ "${client}" = yarn-berry ]]; then
    grep -qF "\"${package}@npm:1.0.0\"" "${directory}/yarn.lock"
    return
  fi
  local integrity
  integrity="$(served_integrity "${package}")" && [[ -n "${integrity}" ]] || return 1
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

# A project of `client` installing `package`, reading every package and asking every audit of
# Vauban.
audited_project() {
  local client="$1" package="$2" directory="$3"
  mkdir -p "${directory}"
  project "${client}" "\"name\":\"audited\",\"private\":true,\"dependencies\":{\"${package}\":\"1.0.0\"}" \
    "${directory}"
  configure "${client}" "${directory}"
  case "${client}" in
    yarn-berry)
      printf 'npmRegistryServer: "%s"\nnpmAuthToken: "%s"\nnpmAlwaysAuth: true\n' "${REGISTRY}" "${TOKEN}" \
        >>"${directory}/.yarnrc.yml"
      ;;
    *) echo "registry=${REGISTRY}" >>"${directory}/.npmrc" ;;
  esac
  (cd "${directory}" && run "${client}" install)
}

# `client`'s audit of `directory`, as JSON.
audit() {
  local client="$1" directory="$2"
  case "${client}" in
    yarn-berry) (cd "${directory}" && run "${client}" npm audit --json) ;;
    *) (cd "${directory}" && run "${client}" audit --json) ;;
  esac
}

# Every auditor installs `AUDITED` before an advisory names it.
publish_audited() {
  publish npm "${AUDITED}"
  for client in "${AUDITORS[@]}"; do
    audited_project "${client}" "${AUDITED}" "${WORK}/${client}-audits-${AUDITED##*/}"
  done
}

# Each advisory `client`'s audit in `file` reports against `AUDITED`, as `<id> <title>`.
reported() {
  local client="$1" file="$2"
  case "${client}" in
    npm) jq -r --arg package "${AUDITED}" '.vulnerabilities[$package].via[]
      | select(type == "object") | "\(.source) \(.title)"' "${file}" ;;
    pnpm-11 | pnpm-12) jq -r --arg package "${AUDITED}" '.advisories[]
      | select(.module_name == $package) | "\(.id) \(.title)"' "${file}" ;;
    yarn-berry) jq -r --arg package "${AUDITED}" 'select(.value == $package)
      | .children | "\(.ID) \(.Issue)"' "${file}" ;;
  esac
}

# `client`'s audit fails on what it installed, reporting `id` by Vauban's id and `title`.
audit_reports() {
  local client="$1" id="$2" title="$3"
  local file="${WORK}/${client}-audit.json"
  audit "${client}" "${WORK}/${client}-audits-${AUDITED##*/}" >"${file}" && return 1
  reported "${client}" "${file}" | tee /dev/stderr | grep -qxF "${id} ${title}"
}

# `client`'s audit passes a tree no advisory names.
audit_passes_a_clean_tree() {
  local client="$1"
  local directory="${WORK}/${client}-audits-pnpm-pad"
  audited_project "${client}" "@clients/pnpm-pad" "${directory}"
  audit "${client}" "${directory}"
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
check "${WORK}/audited.log" "each auditor installs ${AUDITED} before an advisory names it" \
  publish_audited
check "${WORK}/advisories.log" "Vauban files two advisories against ${AUDITED}" file_advisories
for client in "${AUDITORS[@]}"; do
  check "${WORK}/${client}-audits.log" "${client} audit reports the advisory Vauban files against what it installed" \
    audit_reports "${client}" "${ADVISORY}" "${ADVISORY} pads too far"
  check "${WORK}/${client}-audits-unrated.log" "${client} audit reports an advisory its source does not rate" \
    audit_reports "${client}" "${ADVISORY}-UNRATED" \
    "${ADVISORY}-UNRATED pads too far (no severity stated by its source)"
  check "${WORK}/${client}-audits-clean.log" "${client} audit passes a tree no advisory names" \
    audit_passes_a_clean_tree "${client}"
done

check "${WORK}/public-publish.log" "npm publishes @clients/public-pad to a public repository" \
  publish npm "@clients/public-pad" "${BASE}/npm/${PUBLIC}/"
for client in "${CLIENTS[@]}"; do
  check "${WORK}/${client}-public.log" "${client} installs from a public repository without an account" \
    install_without_account "${client}" "@clients/public-pad" "${PUBLIC}"
  check "${WORK}/${client}-private.log" "${client} is refused a private repository without an account" \
    install_without_account_fails "${client}" "@clients/npm-pad" "${REPOSITORY}" "${UNAUTHORIZED[${client}]}"
  check "${WORK}/${client}-public-virtual.log" \
    "${client} does not find, through a public virtual repository, what its private member holds" \
    install_without_account_fails "${client}" "@clients/npm-pad" "${PUBLIC_VIRTUAL}" "${NOT_FOUND[${client}]}"
done
check "${WORK}/public-refused.log" "Vauban refuses a publish to a public repository without an account" \
  publish_without_account_is_refused

exit "${failed}"
