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
  const overHttp = url.startsWith('http:') ? '\n      isAllowInsecureProtocol = true' : '';
  return `dependencyResolutionManagement {
  repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
  repositories {
    maven {
      url = uri("${url}")${overHttp}
      credentials {
        username = "${principal}"
        password = System.getenv("VAUBAN_TOKEN")
      }
    }
  }
}`;
}
