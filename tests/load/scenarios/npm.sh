# shellcheck shell=bash disable=SC2154 # run.sh sets what every scenario reads
# A CI job installs every package of a large project from a remote npm repository: it reads the document
# of each, as pnpm does to know when a version was published, then downloads them.

# What pnpm asks for at once.
NPM_DOWNLOADS_AT_ONCE=64

npm_repositories() { echo "load/npm-$1=$UPSTREAM;ecosystem=npm;read=$PRINCIPAL"; }

npm_job() {
  local base=$1/npm/load/npm-$2 job=$3 path package whose
  for path in '' '/-/%s-1.0.0.tgz'; do
    while read -r package whose; do
      if [[ $whose == own ]] && is_own "${package##*-}"; then package+=-of-$job; fi
      printf 'url = "%s/%s%s"\noutput = "/dev/null"\n' "$base" "$package" "${path/\%s/$package}"
    done <"$work/upstream/packages" |
      requests --parallel --parallel-immediate --parallel-max "$NPM_DOWNLOADS_AT_ONCE" \
        -H "authorization: Bearer $token" -H "accept-encoding: gzip" --config -
  done
}
