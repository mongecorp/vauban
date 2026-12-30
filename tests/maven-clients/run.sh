#!/usr/bin/env bash
# An unmodified mvn deploys a release and a SNAPSHOT build to a local Maven repository, and a
# second build resolves both through a virtual repository over it and a remote, its plugins pulled
# through the remote and one called by its prefix; Gradle resolves the release through the same
# virtual repository. Both read Vauban with the settings the documentation gives, and mvn deploys with the
# lines Get set up gives. The remote's upstream serves the Central files central.sha256 lists,
# fetched once and checked against their digests, so the run never meets Central itself, and limits
# the first plugin a build needs once. Without an account, mvn resolves from a public repository and
# is refused a private one. Maven is pinned to its content, and both run on the JDK the
# host provides.

set -euo pipefail

cd "$(dirname "$0")/../.."

PORT="${VAUBAN_MAVEN_CLIENTS_PORT:-18085}"
UPSTREAM_PORT="${VAUBAN_MAVEN_CLIENTS_UPSTREAM_PORT:-18086}"
PRINCIPAL="maven-clients-$(date +%s)"
RUN="$(date +%s)"
LOCAL="clients/maven-${RUN}"
CENTRAL="clients/central-${RUN}"
VIRTUAL="clients/all-${RUN}"
PUBLIC="clients/maven-public-${RUN}"
PUBLIC_VIRTUAL="clients/maven-public-all-${RUN}"
CACHE="${MAVEN_CLIENTS_CACHE:-${HOME}/.cache/vauban-maven-clients}"
MAVEN_VERSION="3.9.11"
MAVEN_SHA512="bcfe4fe305c962ace56ac7b5fc7a08b87d5abd8b7e89027ab251069faebee516b0ded8961445d6d91ec1985dfe30f8153268843c89aa392733d1a3ec956c9978"
MAVEN_HOME_DIRECTORY="${CACHE}/apache-maven-${MAVEN_VERSION}"
GRADLE_VERSION="8.14.3"
GRADLE_HOME_DIRECTORY="${GRADLE_CACHE:-${HOME}/.cache/gradle-distributions}/gradle-${GRADLE_VERSION}"
source tests/support/serve.sh
source tests/support/get_set_up.sh

WORK="$(mktemp -d)"
trap 'kill "${UPSTREAM_PID:-}" 2>/dev/null || true; stop_vauban; rm -rf "${WORK}"' EXIT

java -version 2>&1 | grep -m1 version

# The pinned Maven, fetched once and checked against its digest before it is unpacked.
if [[ ! -x "${MAVEN_HOME_DIRECTORY}/bin/mvn" ]]; then
  archive="${WORK}/apache-maven-${MAVEN_VERSION}-bin.tar.gz"
  curl -sSfL --retry 5 --retry-all-errors -o "${archive}" \
    "https://archive.apache.org/dist/maven/maven-3/${MAVEN_VERSION}/binaries/apache-maven-${MAVEN_VERSION}-bin.tar.gz"
  echo "${MAVEN_SHA512}  ${archive}" | sha512sum -c --quiet
  mkdir -p "${CACHE}"
  tar -xzf "${archive}" -C "${CACHE}"
fi
if [[ ! -x "${GRADLE_HOME_DIRECTORY}/bin/gradle" ]]; then
  echo "Gradle ${GRADLE_VERSION} is fetched by \`just gradle-clients\`, which runs before this" >&2
  exit 1
fi

# Fetches the Central file at $1 into the cache once, checked against its SHA-256 $2 before it is
# kept, from each of Central's two hosts in turn, three times over; Central limits an address that
# asks too often, so a failure names what each host answered.
fetched_once() {
  local path="$1" digest="$2" kept="${CACHE}/central/$1" answered=""
  [[ -f "${kept}" ]] && return
  mkdir -p "$(dirname "${kept}")"
  for attempt in 1 2 3; do
    for host in repo.maven.apache.org repo1.maven.org; do
      local headers status retry_after
      headers="$(curl -sSL -o "${kept}.part" -D - -w '%{http_code}' \
        "https://${host}/maven2/${path}" || true)"
      status="${headers##*$'\n'}"
      if [[ "${status}" = "200" ]] && echo "${digest}  ${kept}.part" | sha256sum -c --quiet 2>/dev/null; then
        mv "${kept}.part" "${kept}"
        return
      fi
      retry_after="$(grep -i '^retry-after:' <<<"${headers}" | tr -d '\r' | cut -d' ' -f2 || true)"
      answered="${host} ${status}${retry_after:+, retry after ${retry_after} s}"
    done
    sleep "$((attempt * 2))"
  done
  rm -f "${kept}.part"
  echo "Central did not serve ${path} as listed (last: ${answered}): fetching the list failed, not Vauban" >&2
  return 1
}
export -f fetched_once
export CACHE

# The upstream: each listed Central file, fetched once into the cache, four at a time, and checked
# against its digest every run; beside it the SHA-1 Central offers, and the metadata a prefix is
# resolved by.
echo "→ the remote's upstream serves the $(wc -l <tests/maven-clients/central.sha256) Central files listed"
fetched=0
awk '{print $1, $2}' tests/maven-clients/central.sha256 \
  | xargs -P 4 -n 2 bash -c 'fetched_once "$2" "$1"' _ || fetched=$?
# What the cache holds, for CI to key the cache it saves by, a run that fetched only part included.
mkdir -p target/maven-clients
(cd "${CACHE}" && find . -type f | sort) >target/maven-clients/cached
[[ "${fetched}" -eq 0 ]]
upstream="${WORK}/upstream"
while read -r digest path; do
  kept="${CACHE}/central/${path}"
  echo "${digest}  ${kept}" | sha256sum -c --quiet
  mkdir -p "$(dirname "${upstream}/${path}")"
  cp "${kept}" "${upstream}/${path}"
done <tests/maven-clients/central.sha256
cp -r tests/maven-clients/metadata/. "${upstream}/"
find "${upstream}" -type f | while read -r file; do
  sha1sum "${file}" | cut -d' ' -f1 >"${file}.sha1"
done
# The first plugin a build needs is limited once, as Central limits an address that asks too often:
# mvn waits as Vauban tells it and asks again.
RESOURCES_PLUGIN="/org/apache/maven/plugins/maven-resources-plugin/3.3.1/maven-resources-plugin-3.3.1"
LIMITED_ONCE="${RESOURCES_PLUGIN}.pom,${RESOURCES_PLUGIN}.jar" \
  python3 tests/support/limiting_upstream.py "${UPSTREAM_PORT}" "${upstream}" \
  2>"${WORK}/upstream.log" &
UPSTREAM_PID=$!

DECLARED=(
  "${LOCAL};ecosystem=maven;read=${PRINCIPAL};write=${PRINCIPAL}"
  "${CENTRAL}=http://127.0.0.1:${UPSTREAM_PORT};ecosystem=maven;read=${PRINCIPAL}"
  "${VIRTUAL}=[${LOCAL}+${CENTRAL}];ecosystem=maven;read=${PRINCIPAL}"
  "${PUBLIC};ecosystem=maven;anonymous-read;write=${PRINCIPAL}"
  "${PUBLIC_VIRTUAL}=[${PUBLIC}+${LOCAL}];ecosystem=maven;anonymous-read"
)

echo "→ serving on 127.0.0.1:${PORT}"
serve_vauban "${PORT}" "$(IFS=,; echo "${DECLARED[*]}")"
VAUBAN_TOKEN="$(mint_token)"

# The documentation's settings, with the run's principal and token; plain HTTP is this test's alone.
cat >"${WORK}/settings.xml" <<XML
<settings>
  <localRepository>${WORK}/repository</localRepository>
  <servers>
    <server>
      <id>vauban</id>
      <username>${PRINCIPAL}</username>
      <password>${VAUBAN_TOKEN}</password>
    </server>
  </servers>
  <mirrors>
    <mirror>
      <id>vauban</id>
      <mirrorOf>*</mirrorOf>
      <url>${BASE}/maven/${VIRTUAL}</url>
    </mirror>
  </mirrors>
  <profiles>
    <profile>
      <id>vauban</id>
      <repositories>
        <repository>
          <id>central</id>
          <url>https://central</url>
          <snapshots><enabled>true</enabled></snapshots>
        </repository>
      </repositories>
      <pluginRepositories>
        <pluginRepository>
          <id>central</id>
          <url>https://central</url>
          <snapshots><enabled>true</enabled></snapshots>
        </pluginRepository>
      </pluginRepositories>
    </profile>
  </profiles>
  <activeProfiles>
    <activeProfile>vauban</activeProfile>
  </activeProfiles>
</settings>
XML

# Runs mvn in `directory`, with the run's settings alone.
mvn() {
  local directory="$1"
  shift
  "${MAVEN_HOME_DIRECTORY}/bin/mvn" --batch-mode --quiet \
    --settings "${WORK}/settings.xml" --global-settings "${WORK}/settings.xml" \
    --file "${directory}/pom.xml" "$@"
}

# The POM of com.acme:$2, lib unless given, at version $1, deployed to $3, the private repository
# unless given.
library_pom() {
  cat <<XML
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme</groupId>
  <artifactId>${2:-lib}</artifactId>
  <version>$1</version>
  <properties>
    <maven.compiler.release>17</maven.compiler.release>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
  </properties>
$(get_set_up mavenDistribution "${BASE}/maven/${3:-${LOCAL}}")
</project>
XML
}

echo "→ mvn ${MAVEN_VERSION} deploys com.acme:lib:1.0 and a 1.1-SNAPSHOT build to ${LOCAL}"
library="${WORK}/library"
mkdir -p "${library}/src/main/java/com/acme"
echo 'package com.acme; public class Lib {}' >"${library}/src/main/java/com/acme/Lib.java"
library_pom "1.0" >"${library}/pom.xml"
mvn "${library}" deploy
library_pom "1.1-SNAPSHOT" >"${library}/pom.xml"
mvn "${library}" deploy
rm -rf "${WORK}/repository/com/acme"

echo "→ a second build resolves the release and the SNAPSHOT through ${VIRTUAL}"
consumer="${WORK}/consumer"
mkdir -p "${consumer}"
cat >"${consumer}/pom.xml" <<XML
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme</groupId>
  <artifactId>consumer</artifactId>
  <version>1.0</version>
  <dependencies>
    <dependency><groupId>com.acme</groupId><artifactId>lib</artifactId><version>1.0</version></dependency>
  </dependencies>
</project>
XML
tree="$(mvn "${consumer}" dependency:tree -DoutputFile=/dev/stdout)" || {
  echo "${tree}" >&2
  exit 1
}
echo "${tree}"
if ! grep -q "com.acme:lib:jar:1.0:compile" <<<"${tree}"; then
  echo "mvn did not resolve com.acme:lib:1.0 through ${VIRTUAL}" >&2
  exit 1
fi
mvn "${consumer}" dependency:get -Dartifact=com.acme:lib:1.1-SNAPSHOT -Dtransitive=false
if ! compgen -G "${WORK}/repository/com/acme/lib/1.1-SNAPSHOT/lib-1.1-*.jar" >/dev/null; then
  echo "mvn did not resolve com.acme:lib:1.1-SNAPSHOT through ${VIRTUAL}" >&2
  exit 1
fi

echo "→ mvn resolves the plugin \`help\` names by the metadata of its group"
version="$(mvn "${consumer}" help:evaluate -Dexpression=project.version -DforceStdout)" || {
  echo "${version}" >&2
  exit 1
}
if [[ "${version}" != "1.0" ]]; then
  echo "mvn help:evaluate answered '${version}', not the project's version" >&2
  exit 1
fi

echo "→ Gradle ${GRADLE_VERSION} resolves com.acme:lib:1.0 through ${VIRTUAL}"
gradle_consumer="${WORK}/gradle-consumer"
mkdir -p "${gradle_consumer}" "${WORK}/gradle-home"
cat >"${gradle_consumer}/settings.gradle" <<GRADLE
rootProject.name = "consumer"
dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        maven {
            name = "vauban"
            url = uri("${BASE}/maven/${VIRTUAL}")
            allowInsecureProtocol = true
            credentials(PasswordCredentials)
        }
    }
}
GRADLE
cat >"${gradle_consumer}/build.gradle" <<GRADLE
plugins { id "java-library" }
dependencies { implementation("com.acme:lib:1.0") }
tasks.register("resolved") {
    def classpath = configurations.runtimeClasspath
    doLast { classpath.files.each { println("resolved " + it.name) } }
}
GRADLE
printf 'vaubanUsername=%s\nvaubanPassword=%s\n' "${PRINCIPAL}" "${VAUBAN_TOKEN}" \
  >"${WORK}/gradle-home/gradle.properties"
resolved="$(GRADLE_USER_HOME="${WORK}/gradle-home" "${GRADLE_HOME_DIRECTORY}/bin/gradle" \
  --no-daemon --quiet --project-dir "${gradle_consumer}" resolved)"
echo "${resolved}"
if [[ "${resolved}" != "resolved lib-1.0.jar" ]]; then
  echo "Gradle did not resolve com.acme:lib:1.0 through ${VIRTUAL}" >&2
  exit 1
fi

if [[ "$(grep -c '^limited ' "${WORK}/upstream.log")" -ne 2 ]]; then
  echo "the upstream did not limit the resources plugin's pom and jar once each" >&2
  exit 1
fi
echo "→ mvn deploys com.acme:open:1.0 to ${PUBLIC}, public"
library_pom "1.0" open "${PUBLIC}" >"${library}/pom.xml"
mvn "${library}" deploy
rm -rf "${WORK}/repository/com/acme"

# Runs mvn in $2 without an account, against the repository $1 alone: the documentation's settings
# less the server, over a copy of the plugins the run has already pulled.
visitor_mvn() {
  local repository="$1" directory="$2"
  local home="${WORK}/visitor-${repository##*/}"
  shift 2
  mkdir -p "${home}"
  cp -r "${WORK}/repository" "${home}/"
  sed -e '/<servers>/,/<\/servers>/d' -e "s|/maven/${VIRTUAL}<|/maven/${repository}<|" \
    -e "s|${WORK}/repository<|${home}/repository<|" "${WORK}/settings.xml" >"${home}/settings.xml"
  "${MAVEN_HOME_DIRECTORY}/bin/mvn" --batch-mode --quiet \
    --settings "${home}/settings.xml" --global-settings "${home}/settings.xml" \
    --file "${directory}/pom.xml" "$@"
}

# The command given fails, saying `reason` of `subject`.
fails_saying() {
  local subject="$1" reason="$2" said
  shift 2
  if said="$("$@" 2>&1)" || ! grep -F "${subject}" <<<"${said}" | grep -qF "${reason}"; then
    echo "${said}" >&2
    echo "mvn was expected to fail, saying of ${subject}: ${reason}" >&2
    exit 1
  fi
}

echo "→ without an account, mvn resolves com.acme:open:1.0 from ${PUBLIC}"
visitor_mvn "${PUBLIC}" "${consumer}" dependency:get -Dartifact=com.acme:open:1.0 -Dtransitive=false
if [[ ! -f "${WORK}/visitor-${PUBLIC##*/}/repository/com/acme/open/1.0/open-1.0.jar" ]]; then
  echo "mvn did not resolve com.acme:open:1.0 without an account" >&2
  exit 1
fi

echo "→ without an account, it is refused ${LOCAL}, private"
fails_saying "com.acme:lib" "status code: 401" \
  visitor_mvn "${LOCAL}" "${consumer}" dependency:get -Dartifact=com.acme:lib:1.0 -Dtransitive=false

echo "→ without an account, it does not find through ${PUBLIC_VIRTUAL} what only the private member holds"
fails_saying "com.acme:lib" "Could not find artifact" \
  visitor_mvn "${PUBLIC_VIRTUAL}" "${consumer}" dependency:get -Dartifact=com.acme:lib:1.0 -Dtransitive=false

echo "→ without an account, it is refused a deploy to ${PUBLIC}"
library_pom "2.0" open "${PUBLIC}" >"${library}/pom.xml"
fails_saying "com.acme:open" "status code: 401" visitor_mvn "${PUBLIC}" "${library}" deploy

echo "✓ mvn and Gradle deploy and resolve through Vauban, unmodified, waiting where its upstream limits requests"
