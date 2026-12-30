#!/usr/bin/env bash
# Gradle publishes a library with two variants to Vauban with the lines Get set up gives, Gradle
# module metadata included, and a second build resolves the variant only that metadata names: read
# by its POM alone, Gradle finds no variant offering it. Without an account, Gradle resolves from a
# public repository and is refused a private one. Gradle is pinned to its content, and runs on the
# JDK the host provides.

set -euo pipefail

cd "$(dirname "$0")/../.."

PORT="${VAUBAN_GRADLE_CLIENTS_PORT:-18084}"
PRINCIPAL="gradle-clients-$(date +%s)"
REPOSITORY="clients/gradle-$(date +%s)"
PUBLIC="clients/gradle-public-$(date +%s)"
PUBLIC_VIRTUAL="clients/gradle-public-all-$(date +%s)"
GRADLE_VERSION="8.14.3"
GRADLE_SHA256="bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531"
GRADLE_HOME_DIRECTORY="${GRADLE_CACHE:-${HOME}/.cache/gradle-distributions}/gradle-${GRADLE_VERSION}"
source tests/support/serve.sh
source tests/support/get_set_up.sh

WORK="$(mktemp -d)"
trap 'stop_vauban; rm -rf "${WORK}"' EXIT

java -version 2>&1 | grep -m1 version

# The pinned Gradle, fetched once and checked against its digest before it is unpacked.
if [[ ! -x "${GRADLE_HOME_DIRECTORY}/bin/gradle" ]]; then
  archive="${WORK}/gradle-${GRADLE_VERSION}-bin.zip"
  curl -sSfL -o "${archive}" \
    "https://github.com/gradle/gradle-distributions/releases/download/v${GRADLE_VERSION}/gradle-${GRADLE_VERSION}-bin.zip"
  echo "${GRADLE_SHA256}  ${archive}" | sha256sum -c --quiet
  mkdir -p "$(dirname "${GRADLE_HOME_DIRECTORY}")"
  unzip -q "${archive}" -d "$(dirname "${GRADLE_HOME_DIRECTORY}")"
fi

# Runs Gradle in `directory`, in a home of its own so no person's configuration reaches it.
gradle() {
  local directory="$1"
  shift
  GRADLE_USER_HOME="${WORK}/gradle-home" "${GRADLE_HOME_DIRECTORY}/bin/gradle" \
    --no-daemon --quiet --project-dir "${directory}" "$@"
}

# The repositories this run declares, comma-separated as VAUBAN_REPOSITORIES takes them.
DECLARED=(
  "${REPOSITORY};ecosystem=maven;read=${PRINCIPAL};write=${PRINCIPAL}"
  "${PUBLIC};ecosystem=maven;anonymous-read;write=${PRINCIPAL}"
  "${PUBLIC_VIRTUAL}=[${PUBLIC}+${REPOSITORY}];ecosystem=maven;anonymous-read"
)

echo "→ serving on 127.0.0.1:${PORT}"
serve_vauban "${PORT}" "$(IFS=,; echo "${DECLARED[*]}")"
VAUBAN_MAVEN="${BASE}/maven/${REPOSITORY}"
VAUBAN_TOKEN="$(mint_token)"
export VAUBAN_TOKEN

# How a build reaches the Maven repository at $1, with the run's token: plain HTTP is this test's
# alone.
maven_repository() {
  cat <<GRADLE
    maven {
        url = uri("$1")
        allowInsecureProtocol = true
        credentials(HttpHeaderCredentials) {
            name = "Authorization"
            value = "Bearer " + System.getenv("VAUBAN_TOKEN")
        }
        authentication { header(HttpHeaderAuthentication) }
    }
GRADLE
}

echo "→ Gradle ${GRADLE_VERSION} publishes com.acme:lib:1.0, its main jar and its fast variant"
library="${WORK}/library"
mkdir -p "${library}/src/main/java/com/acme" "${library}/src/fast/java/com/acme/fast"
echo 'rootProject.name = "lib"' >"${library}/settings.gradle.kts"
cat >"${library}/build.gradle.kts" <<GRADLE
plugins {
    \`java-library\`
    \`maven-publish\`
}
group = "com.acme"
version = "1.0"
val fast by sourceSets.creating
java {
    registerFeature("fast") { usingSourceSet(fast) }
}
publishing {
    publications { create<MavenPublication>("library") { from(components["java"]) } }
}
$(get_set_up gradlePublishing "${VAUBAN_MAVEN}" "${PRINCIPAL}")
GRADLE
echo 'package com.acme; public class Lib {}' >"${library}/src/main/java/com/acme/Lib.java"
echo 'package com.acme.fast; public class Fast {}' >"${library}/src/fast/java/com/acme/fast/Fast.java"
gradle "${library}" publish

release="${VAUBAN_MAVEN}/com/acme/lib/1.0"
fetched() {
  curl -sSf -H "Authorization: Bearer ${VAUBAN_TOKEN}" "$1"
}

echo "→ the module metadata is held and states each file as Vauban serves it"
fetched "${release}/lib-1.0.module" >"${WORK}/lib-1.0.module"
mapfile -t files < <(jq -r '.variants[].files[]?.url' "${WORK}/lib-1.0.module" | sort -u)
if [[ "${#files[@]}" -lt 2 ]]; then
  echo "the module metadata names ${#files[@]} file(s), not each variant's" >&2
  exit 1
fi
for file in "${files[@]}"; do
  stated="$(jq -r --arg url "${file}" \
    '[.variants[].files[]? | select(.url == $url) | "\(.size) \(.sha256)"] | first' \
    "${WORK}/lib-1.0.module")"
  fetched "${release}/${file}" >"${WORK}/served"
  served="$(stat -c %s "${WORK}/served") $(sha256sum "${WORK}/served" | cut -d' ' -f1)"
  if [[ "${stated}" != "${served}" ]]; then
    echo "${file}: the module metadata states ${stated}, Vauban serves ${served}" >&2
    exit 1
  fi
done

echo "→ a second build asks for the fast variant, which only the module metadata names"
consumer="${WORK}/consumer"
mkdir -p "${consumer}"
echo 'rootProject.name = "consumer"' >"${consumer}/settings.gradle"
cat >"${consumer}/build.gradle" <<GRADLE
plugins { id "java-library" }
repositories {
$(maven_repository "${VAUBAN_MAVEN}")
}
dependencies {
    implementation("com.acme:lib:1.0") {
        capabilities { requireCapability("com.acme:lib-fast") }
    }
}
tasks.register("resolved") {
    def classpath = configurations.runtimeClasspath
    doLast { classpath.files.each { println("resolved " + it.name) } }
}
GRADLE
resolved="$(gradle "${consumer}" resolved)"
echo "${resolved}"
if [[ "${resolved}" != "resolved lib-1.0-fast.jar" ]]; then
  echo "Gradle did not resolve the fast variant alone" >&2
  exit 1
fi

# The library com.acme:open:1.0, in `directory`, publishing with the `publishing` lines given.
open_library() {
  local directory="$1" publishing="$2"
  mkdir -p "${directory}/src/main/java/com/acme"
  echo 'rootProject.name = "open"' >"${directory}/settings.gradle.kts"
  echo 'package com.acme; public class Open {}' >"${directory}/src/main/java/com/acme/Open.java"
  cat >"${directory}/build.gradle.kts" <<GRADLE
plugins {
    \`java-library\`
    \`maven-publish\`
}
group = "com.acme"
version = "1.0"
publishing {
    publications { create<MavenPublication>("library") { from(components["java"]) } }
}
${publishing}
GRADLE
}

# Resolves com.acme:$1:1.0 from the repository $2 without an account, in a home no token or cached
# artifact ever reached.
resolve_without_account() {
  local artifact="$1" repository="$2"
  local directory="${WORK}/visitor-${repository##*/}-${artifact}"
  mkdir -p "${directory}"
  echo 'rootProject.name = "visitor"' >"${directory}/settings.gradle"
  cat >"${directory}/build.gradle" <<GRADLE
plugins { id "java-library" }
repositories {
    maven {
        url = uri("${BASE}/maven/${repository}")
        allowInsecureProtocol = true
    }
}
dependencies { implementation("com.acme:${artifact}:1.0") }
tasks.register("resolved") {
    def classpath = configurations.runtimeClasspath
    doLast { classpath.files.each { println("resolved " + it.name) } }
}
GRADLE
  visitor_gradle "${directory}" resolved
}

visitor_gradle() {
  local directory="$1"
  shift
  env -u VAUBAN_TOKEN GRADLE_USER_HOME="${WORK}/visitor-gradle-home" \
    "${GRADLE_HOME_DIRECTORY}/bin/gradle" --no-daemon --quiet --project-dir "${directory}" "$@"
}

# The command given fails, saying `reason`.
fails_saying() {
  local reason="$1" said
  shift
  if said="$("$@" 2>&1)" || ! grep -qF "${reason}" <<<"${said}"; then
    echo "${said}" >&2
    echo "Gradle was expected to fail, saying: ${reason}" >&2
    exit 1
  fi
}

echo "→ without an account, Gradle resolves com.acme:open:1.0 from ${PUBLIC}, public"
open_library "${WORK}/open" "$(get_set_up gradlePublishing "${BASE}/maven/${PUBLIC}" "${PRINCIPAL}")"
gradle "${WORK}/open" publish
resolved="$(resolve_without_account open "${PUBLIC}")"
echo "${resolved}"
if [[ "${resolved}" != "resolved open-1.0.jar" ]]; then
  echo "Gradle did not resolve com.acme:open:1.0 without an account" >&2
  exit 1
fi

echo "→ without an account, it is refused ${REPOSITORY}, private"
fails_saying "Received status code 401" resolve_without_account lib "${REPOSITORY}"

echo "→ without an account, it does not find through ${PUBLIC_VIRTUAL} what only the private member holds"
fails_saying "Could not find com.acme:lib:1.0." resolve_without_account lib "${PUBLIC_VIRTUAL}"

echo "→ without an account, it is refused a publish to ${PUBLIC}"
open_library "${WORK}/visitor-open" "publishing {
    repositories {
        maven {
            url = uri(\"${BASE}/maven/${PUBLIC}\")
            isAllowInsecureProtocol = true
        }
    }
}"
fails_saying "Received status code 401" visitor_gradle "${WORK}/visitor-open" publish

echo "✓ Gradle publishes and resolves through its module metadata, and reads what is public without an account"
