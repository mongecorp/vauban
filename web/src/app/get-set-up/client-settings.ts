/** The `.npmrc` lines that point npm, pnpm and Yarn 1 at `url`. */
export function npmrcLines(url: string): string {
  return `registry=${url}
${url.replace(/^https?:/, '')}:_authToken=\${VAUBAN_TOKEN}`;
}

/** The `.yarnrc.yml` lines that point Yarn 2 and later at `url`. */
export function yarnrcLines(url: string): string {
  return `npmRegistryServer: "${url}"
npmAlwaysAuth: true
npmAuthToken: "\${VAUBAN_TOKEN}"`;
}

/** The `settings.xml` with which Maven reads everything through `url`, as `principal`. */
export function mavenSettings(url: string, principal: string): string {
  return `<settings>
  <servers>
    <server>
      <id>vauban</id>
      <username>${principal}</username>
      <password>\${env.VAUBAN_TOKEN}</password>
    </server>
  </servers>
  <mirrors>
    <mirror>
      <id>vauban</id>
      <mirrorOf>*</mirrorOf>
      <url>${url}</url>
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
</settings>`;
}

/** What makes `url` the only repository Gradle reads dependencies from, as `principal`. */
export function gradleRepository(url: string, principal: string): string {
  return `dependencyResolutionManagement {
  repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
${gradleRepositories(url, principal)}
}`;
}

/** The `config.toml` with which Cargo reads `url` in place of crates.io. */
export function cargoReplacingCratesIo(url: string): string {
  return `${cargoRegistry('vauban', url)}

[source.crates-io]
replace-with = "vauban"`;
}

/** The `config.toml` with which Cargo reads `url` beside crates.io, for the crates that ask for it. */
export function cargoNamedRegistry(url: string): string {
  return cargoRegistry('vauban-private', url);
}

/** The `.npmrc` line with which npm, pnpm and Yarn 1 publish to `url`. */
export function npmrcPublishLine(url: string): string {
  return `${url.replace(/^https?:/, '')}:_authToken=\${VAUBAN_TOKEN}`;
}

/** What a `package.json` names to publish to `url`. */
export function publishConfig(url: string): string {
  return `"publishConfig": { "registry": "${url}" }`;
}

/** The `.yarnrc.yml` line with which Yarn 2 and later publishes to `url`. */
export function yarnrcPublishLine(url: string): string {
  return `npmPublishRegistry: "${url}"`;
}

/** What a `pom.xml` deploys to `url` with, signed in as the server `settings.xml` names. */
export function mavenDistribution(url: string): string {
  return `<distributionManagement>
  <repository>
    <id>vauban</id>
    <url>${url}</url>
  </repository>
  <snapshotRepository>
    <id>vauban</id>
    <url>${url}</url>
  </snapshotRepository>
</distributionManagement>`;
}

/** What makes Gradle's `maven-publish` publish to `url`, as `principal`. */
export function gradlePublishing(url: string, principal: string): string {
  return `publishing {
${gradleRepositories(url, principal)}
}`;
}

function gradleRepositories(url: string, principal: string): string {
  const overHttp = url.startsWith('http:') ? '\n      isAllowInsecureProtocol = true' : '';
  return `  repositories {
    maven {
      url = uri("${url}")${overHttp}
      credentials {
        username = "${principal}"
        password = System.getenv("VAUBAN_TOKEN")
      }
    }
  }`;
}

function cargoRegistry(name: string, url: string): string {
  return `[registries.${name}]
index = "${url}"
credential-provider = "cargo:token"`;
}
