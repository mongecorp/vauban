# shellcheck shell=bash disable=SC2154 # run.sh sets what every scenario reads
# A CI job resolves the libraries of a large project from a remote Maven repository.

# What Maven downloads at once.
MAVEN_DOWNLOADS_AT_ONCE=5

maven_repositories() { echo "load/maven-$1=$UPSTREAM;ecosystem=maven;read=$PRINCIPAL"; }

maven_job() {
  local base=$1 step=$2 job=$3 library kind
  for library in "$work"/upstream/library-*-1.0.0.pom; do
    library=${library##*/} library=${library%-1.0.0.pom}
    if is_own "${library##*-}"; then library+=-of-$job; fi
    for kind in pom jar; do
      printf 'url = "%s/maven/load/maven-%s/load/%s/1.0.0/%s-1.0.0.%s"\noutput = "/dev/null"\n' \
        "$base" "$step" "$library" "$library" "$kind"
    done
  done | requests --parallel --parallel-immediate --parallel-max "$MAVEN_DOWNLOADS_AT_ONCE" \
    -H "authorization: Bearer $token" --config -
}
