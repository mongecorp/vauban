import { Clipboard } from '@angular/cdk/clipboard';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { withSigns } from '@shared/sign.testing';
import { Session } from '@core/session/session';
import { GetSetUp } from './get-set-up';
import { expectFocusedAndBusy } from '@shared/sending.testing';

const TOKENS = { method: 'GET', href: '/api/tokens/offered' };
const MINT = { method: 'POST', href: '/api/tokens/offered/mint' };
const PROVE_WITH_PASSWORD = { method: 'POST', href: '/api/session/proof' };
const PREVIEW_REACH = { method: 'POST', href: '/api/tokens/offered/reach' };

const SIGNED_IN = {
  principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'jordan' },
  affordances: {
    secondFactors: { method: 'GET', href: '/api/second-factors' },
    tokens: TOKENS,
    signOut: { method: 'DELETE', href: '/api/session' },
  },
};

const LAPTOP = {
  id: '0190c8f0-0000-7000-8000-0000000000c1',
  name: 'jordan-laptop',
  kind: 'personal',
  scope: null,
  expiresAt: '2027-03-01T09:30:00Z',
  revokedAt: null,
  isDeclared: false,
  affordances: { revoke: { method: 'DELETE', href: '/api/tokens/offered/c1' } },
};

const OLD_CI = {
  id: '0190c8f0-0000-7000-8000-0000000000c2',
  name: 'old-ci-token',
  kind: 'personal',
  scope: [{ repository: 'team-a/api', action: 'read' }],
  expiresAt: '2026-09-01T09:30:00Z',
  revokedAt: '2026-06-01T10:00:00Z',
  isDeclared: false,
  affordances: { revoke: null },
};

function tokens(overrides: object = {}) {
  return {
    tokens: [LAPTOP, OLD_CI],
    registry: 'vauban.example',
    reachable: [
      {
        repository: 'team-a/api',
        actions: ['read', 'write'],
        ecosystem: 'oci',
        kind: 'local',
        clientUrl: null,
      },
    ],
    affordances: { mint: MINT },
    ...overrides,
  };
}

const MINTED = {
  token: { ...LAPTOP, id: '0190c8f0-0000-7000-8000-0000000000c3', name: 'build-box' },
  secret: 'vbt_3q2l7Vx9mZJ0aQh8sYw1kR5nT6uE4oPd',
};

const MAVEN_SETTINGS = `<settings>
  <servers>
    <server>
      <id>vauban</id>
      <username>jordan</username>
      <password>\${env.VAUBAN_TOKEN}</password>
    </server>
  </servers>
  <mirrors>
    <mirror>
      <id>vauban</id>
      <mirrorOf>*</mirrorOf>
      <url>https://vauban.example/maven/maven</url>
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

const GRADLE_REPOSITORY = `dependencyResolutionManagement {
  repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
  repositories {
    maven {
      url = uri("https://vauban.example/maven/maven")
      credentials {
        username = "jordan"
        password = System.getenv("VAUBAN_TOKEN")
      }
    }
  }
}`;

const MAVEN_DISTRIBUTION = `<distributionManagement>
  <repository>
    <id>vauban</id>
    <url>https://vauban.example/maven/maven-team</url>
  </repository>
  <snapshotRepository>
    <id>vauban</id>
    <url>https://vauban.example/maven/maven-team</url>
  </snapshotRepository>
</distributionManagement>`;

const GRADLE_PUBLISHING = `publishing {
  repositories {
    maven {
      url = uri("https://vauban.example/maven/maven-team")
      credentials {
        username = "jordan"
        password = System.getenv("VAUBAN_TOKEN")
      }
    }
  }
}`;

const OK = { status: 200, statusText: 'OK' };
const CREATED = { status: 201, statusText: 'Created' };
const NO_CONTENT = { status: 204, statusText: 'No Content' };
const FORBIDDEN = { status: 403, statusText: 'Forbidden' };

describe('GetSetUp', () => {
  let clipboard: { copy: ReturnType<typeof vi.fn> };
  let server: HttpTestingController;

  beforeEach(async () => {
    clipboard = { copy: vi.fn().mockReturnValue(true) };
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: Clipboard, useValue: clipboard },
      ],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(Session).load();
    server.expectOne('/api/session').flush(SIGNED_IN);
    await loading;
  });

  afterEach(() => server.verify());

  async function opened(answer: object = tokens()) {
    const fixture = TestBed.createComponent(GetSetUp);
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: TOKENS.href }).flush(answer, OK);
    await settled(fixture);
    return fixture;
  }

  async function settled(fixture: ComponentFixture<GetSetUp>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  function text(fixture: ComponentFixture<GetSetUp>) {
    return (fixture.nativeElement as HTMLElement).textContent ?? '';
  }

  function control(name: string) {
    return Array.from(document.querySelectorAll<HTMLButtonElement>('button')).find(
      (button) => button.getAttribute('aria-label') === name || button.textContent?.trim() === name,
    );
  }

  function field(label: string) {
    const labelled = Array.from(document.querySelectorAll('label')).find(
      (candidate) => candidate.textContent?.trim() === label,
    );
    return document.getElementById(labelled!.htmlFor) as HTMLInputElement & HTMLSelectElement;
  }

  function type(label: string, value: string) {
    const typed = field(label);
    typed.value = value;
    typed.dispatchEvent(new Event('input'));
  }

  function choose(label: string, value: string) {
    const chosen = field(label);
    chosen.value = value;
    chosen.dispatchEvent(new Event('input'));
    chosen.dispatchEvent(new Event('change'));
  }

  async function minted(fixture: ComponentFixture<GetSetUp>, read: object = tokens()) {
    type('Name (required)', 'build-box');
    control('Create token')!.click();
    await settled(fixture);
    const sent = server.expectOne({ method: 'POST', url: MINT.href });
    sent.flush(MINTED, CREATED);
    await settled(fixture);
    server.expectOne({ method: 'GET', url: TOKENS.href }).flush(read, OK);
    await settled(fixture);
    return sent.request.body;
  }

  it('draws the keys while its reader holds no token', async () => {
    const fixture = await opened(tokens({ tokens: [] }));

    expect((fixture.nativeElement as HTMLElement).querySelector('vb-drawing')).not.toBeNull();
  });

  it('draws nothing beside the tokens its reader holds', async () => {
    const fixture = await opened();

    expect((fixture.nativeElement as HTMLElement).querySelector('vb-drawing')).toBeNull();
  });

  it('says leaving loses the minted secret, and that the page asks before', async () => {
    const fixture = await opened();

    await minted(fixture);

    expect(text(fixture)).toContain(
      'Leaving this page loses it, and the page asks before you leave.',
    );
  });

  it('asks before the tab closes while the minted secret is on screen', async () => {
    const fixture = await opened();
    await minted(fixture);

    const closing = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(closing);

    expect(closing.defaultPrevented).toBe(true);
  });

  it('lets the tab close when no secret is on screen', async () => {
    await opened();

    const closing = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(closing);

    expect(closing.defaultPrevented).toBe(false);
  });

  it('marks a token that expires within seven days, in words', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2027-02-26T09:30:00Z'));
    const fixture = await opened(tokens({ tokens: [LAPTOP] }));
    vi.useRealTimers();

    const said = withSigns(fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(said.replace(/\s+/g, ' ')).toContain('everything you may do 2027-03-01⚠within 7 days');
  });

  it('says a token that has expired, unrevoked, expired, rather than that it soon will', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2027-03-02T09:30:00Z'));
    const fixture = await opened(tokens({ tokens: [LAPTOP] }));
    vi.useRealTimers();

    const said = text(fixture).replace(/\s+/g, ' ');
    expect(said).toContain('everything you may do expired 2027-03-01');
    expect(said).not.toContain('within 7 days');
  });

  it('says why a token must expire, as the expiry field’s description', async () => {
    await opened();

    const hint = document.getElementById(
      field('Expires (required)').getAttribute('aria-describedby') ?? '',
    );
    expect(hint?.textContent?.trim()).toBe('Tokens without expiry cannot be safely inherited.');
  });

  it('says the token is shown once before it is created', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('This token is shown once and never again.');
  });

  it('states the rule a token’s name follows, as the name field’s description', async () => {
    const fixture = await opened();
    const name = fixture.nativeElement.querySelector('#token-name') as HTMLInputElement;
    const described = fixture.nativeElement.querySelector(
      `#${name.getAttribute('aria-describedby')}`,
    ) as HTMLElement | null;

    expect(described?.textContent?.replace(/\s+/g, ' ').trim()).toBe(
      'Lowercase letters, digits and . _ -, starting with a letter or a digit.',
    );
    expect(
      Array.from(described?.querySelectorAll('code') ?? [], (code) => code.textContent),
    ).toEqual(['.', '_', '-']);
  });

  it('mints a token as offered, with its name and the expiry it must have', async () => {
    const fixture = await opened();
    choose('Expires (required)', '30');

    const body = await minted(fixture);

    expect(body).toEqual({ name: 'build-box', expiresInDays: 30 });
  });

  it('keeps the focus on a busy button while creating a token, and sends nothing more when pressed again', async () => {
    const fixture = await opened();
    type('Name (required)', 'build-box');
    const sending = control('Create token')!;
    sending.focus();

    sending.click();
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne({ method: 'POST', url: MINT.href });
    expectFocusedAndBusy(sending);
  });

  it('narrows a token to the reach the person ticks', async () => {
    const fixture = await opened();
    field('read on team-a/api').click();

    const body = await minted(fixture);

    expect(body).toEqual({
      name: 'build-box',
      expiresInDays: 90,
      scope: [{ repository: 'team-a/api', action: 'read' }],
    });
  });

  function reaching(ecosystem: string) {
    return tokens({
      reachable: [{ repository: 'team-a/api', actions: ['read', 'write'], ecosystem }],
    });
  }

  it('says a push of an image also needs read while write alone is ticked on its repository', async () => {
    const fixture = await opened(reaching('oci'));
    const status = document.querySelector('fieldset [role="status"]');
    expect(status?.textContent?.trim()).toBe('');

    field('write on team-a/api').click();
    await settled(fixture);
    expect(status?.textContent?.trim()).toBe('docker push also needs read on this repository.');

    field('read on team-a/api').click();
    await settled(fixture);
    expect(text(fixture)).not.toContain('also needs read');
  });

  it('says that a push also needs read with the box it is about', async () => {
    const fixture = await opened(reaching('oci'));

    field('write on team-a/api').click();
    await settled(fixture);

    const described = field('write on team-a/api').getAttribute('aria-describedby');
    expect(document.getElementById(described ?? '')?.textContent?.trim()).toBe(
      'docker push also needs read on this repository.',
    );
  });

  it('says nothing of docker push where write alone is ticked on another ecosystem’s repository', async () => {
    const fixture = await opened(reaching('npm'));

    field('write on team-a/api').click();
    await settled(fixture);

    expect(text(fixture)).not.toContain('docker push also');
  });

  it('still creates a token narrowed to write alone, without adding read', async () => {
    const fixture = await opened(reaching('oci'));
    field('write on team-a/api').click();

    const body = await minted(fixture);

    expect(body).toEqual({
      name: 'build-box',
      expiresInDays: 90,
      scope: [{ repository: 'team-a/api', action: 'write' }],
    });
  });

  function reached(repository: string, ecosystem: string, kind: string, overrides: object = {}) {
    const slash = ecosystem === 'npm' ? '/' : '';
    return {
      repository,
      ecosystem,
      kind,
      actions: ['read'],
      clientUrl: `https://vauban.example/${ecosystem}/${repository}${slash}`,
      ...overrides,
    };
  }

  function snippet(names: string) {
    return control(`Copy ${names}`)?.closest('vb-snippet')?.querySelector('code')?.textContent;
  }

  function options(label: string) {
    return Array.from(field(label).options, (option) => option.textContent?.trim());
  }

  it('points npm, pnpm and Yarn at the one virtual npm repository a token reaches, and names it', async () => {
    const fixture = await opened(
      tokens({
        reachable: [reached('npm-team', 'npm', 'local'), reached('npm', 'npm', 'virtual')],
      }),
    );

    expect(text(fixture).replace(/\s+/g, ' ')).toContain(
      'npm, pnpm and Yarn read through npm, the one virtual npm repository this token reaches.',
    );
    expect(snippet('the .npmrc lines')).toBe(
      'registry=https://vauban.example/npm/npm/\n' +
        '//vauban.example/npm/npm/:_authToken=${VAUBAN_TOKEN}',
    );
    expect(snippet('the .yarnrc.yml lines')).toBe(
      'npmRegistryServer: "https://vauban.example/npm/npm/"\n' +
        'npmAlwaysAuth: true\n' +
        'npmAuthToken: "${VAUBAN_TOKEN}"',
    );
  });

  it('gives the line Yarn 1 needs besides, to copy by itself', async () => {
    const fixture = await opened(tokens({ reachable: [reached('npm', 'npm', 'virtual')] }));

    expect(text(fixture)).toContain('Yarn 1 also needs this line:');
    expect(snippet('the Yarn 1 line')).toBe('always-auth=true');
  });

  it('offers each npm repository a token reaches, with its kind, where several are virtual', async () => {
    const fixture = await opened(
      tokens({
        reachable: [
          reached('npm', 'npm', 'virtual'),
          reached('npm-internal', 'npm', 'virtual'),
          reached('npm-team', 'npm', 'local'),
          reached('npmjs', 'npm', 'remote'),
        ],
      }),
    );
    expect(options('npm repository')).toEqual([
      'npm — virtual',
      'npm-internal — virtual',
      'npm-team — local',
      'npmjs — remote',
    ]);

    choose('npm repository', 'npm-team');
    await settled(fixture);

    expect(snippet('the .npmrc lines')).toContain('registry=https://vauban.example/npm/npm-team/');
  });

  it('offers the repositories a token reaches where none is virtual', async () => {
    await opened(tokens({ reachable: [reached('central', 'maven', 'remote')] }));

    expect(options('Maven repository')).toEqual(['central — remote']);
    expect(snippet('the settings.xml')).toContain(
      '<url>https://vauban.example/maven/central</url>',
    );
  });

  it('points Maven and Gradle at the one virtual Maven repository, as the person signed in', async () => {
    const fixture = await opened(tokens({ reachable: [reached('maven', 'maven', 'virtual')] }));

    expect(text(fixture).replace(/\s+/g, ' ')).toContain(
      'Maven and Gradle read through maven, the one virtual Maven repository this token reaches.',
    );
    expect(snippet('the settings.xml')).toBe(MAVEN_SETTINGS);
    expect(snippet('the Gradle repository')).toBe(GRADLE_REPOSITORY);
  });

  it('lets Gradle read over http only on an install reached that way', async () => {
    const clientUrl = 'http://localhost:8080/maven/maven';
    await opened(tokens({ reachable: [reached('maven', 'maven', 'virtual', { clientUrl })] }));

    expect(snippet('the Gradle repository')).toContain(
      `url = uri("${clientUrl}")\n      isAllowInsecureProtocol = true\n      credentials {`,
    );
  });

  it.each([
    [
      'no package repository is reached',
      reached('team-a/api', 'oci', 'local', { clientUrl: null }),
    ],
    ['the install names no public address', reached('npm', 'npm', 'virtual', { clientUrl: null })],
    ['nothing may be read', reached('npm', 'npm', 'virtual', { actions: ['write'] })],
  ])('gives no package client’s lines where %s', async (_, reachable) => {
    const fixture = await opened(tokens({ reachable: [reachable] }));

    expect(control('Copy the .npmrc lines')).toBeUndefined();
    expect(control('Copy the settings.xml')).toBeUndefined();
    expect(text(fixture)).not.toContain('VAUBAN_TOKEN');
  });

  it('gives docker login only where the token reaches an OCI repository', async () => {
    await opened(
      tokens({
        reachable: [reached('npm', 'npm', 'virtual'), reached('maven', 'maven', 'virtual')],
      }),
    );

    expect(control('Copy the docker login command')).toBeUndefined();
  });

  it('says the operator has not named where clients log in, where that leaves nothing to copy', async () => {
    const fixture = await opened(
      tokens({
        registry: null,
        reachable: [reached('npm', 'npm', 'virtual', { clientUrl: null })],
      }),
    );

    expect(document.querySelector('[aria-labelledby="use"]')?.textContent?.trim()).toMatch(
      /The operator has not named where registry clients log in\.$/,
    );
  });

  it('says in one sentence that a token reaching nothing a client reads has nothing to copy', async () => {
    const fixture = await opened(
      tokens({ reachable: [reached('npm', 'npm', 'virtual', { actions: ['write'] })] }),
    );

    expect(document.querySelector('[aria-labelledby="use"]')?.textContent?.trim()).toMatch(
      /This token reaches no repository a client can be pointed at\.$/,
    );
  });

  it('keeps docker login for a token that reaches nothing yet, as on a fresh install', async () => {
    const fixture = await opened(tokens({ reachable: [] }));

    expect(control('Copy the docker login command')).toBeDefined();
    expect(text(fixture)).not.toContain('This token reaches no repository');
  });

  it('says in one sentence that a token narrowed to nothing has no client to point', async () => {
    const fixture = await opened(
      tokens({
        reachable: [reached('npm', 'npm', 'virtual')],
        affordances: { mint: MINT, previewReach: PREVIEW_REACH },
      }),
    );

    field('read on npm').click();
    server.expectOne({ method: 'POST', url: PREVIEW_REACH.href }).flush({ reachable: [] }, OK);
    await settled(fixture);

    expect(control('Copy the docker login command')).toBeUndefined();
    expect(document.querySelector('[aria-labelledby="use"]')?.textContent?.trim()).toMatch(
      /This token reaches no repository a client can be pointed at\.$/,
    );
  });

  it('gives what npm, pnpm and Yarn publish with where the token may write to a local npm repository', async () => {
    await opened(
      tokens({
        reachable: [
          reached('npm', 'npm', 'virtual'),
          reached('npm-team', 'npm', 'local', { actions: ['read', 'write'], canPublish: true }),
        ],
      }),
    );

    expect([
      snippet('the .npmrc line to publish'),
      snippet('the publishConfig'),
      snippet('the .yarnrc.yml line to publish'),
    ]).toEqual([
      '//vauban.example/npm/npm-team/:_authToken=${VAUBAN_TOKEN}',
      '"publishConfig": { "registry": "https://vauban.example/npm/npm-team/" }',
      'npmPublishRegistry: "https://vauban.example/npm/npm-team/"',
    ]);
  });

  it('offers each local repository the token may write to, to publish to the one chosen', async () => {
    const fixture = await opened(
      tokens({
        reachable: [
          reached('npm-a', 'npm', 'local', { actions: ['read', 'write'], canPublish: true }),
          reached('npm-b', 'npm', 'local', { actions: ['read', 'write'], canPublish: true }),
        ],
      }),
    );
    expect(options('npm repository to publish to')).toEqual(['npm-a', 'npm-b']);

    choose('npm repository to publish to', 'npm-b');
    await settled(fixture);

    expect(snippet('the .npmrc line to publish')).toBe(
      '//vauban.example/npm/npm-b/:_authToken=${VAUBAN_TOKEN}',
    );
  });

  it('gives nothing to publish with where the server says the token may publish nowhere', async () => {
    await opened(
      tokens({
        reachable: [reached('npm-team', 'npm', 'local', { actions: ['read', 'write'] })],
      }),
    );

    expect(control('Copy the .npmrc line to publish')).toBeUndefined();
  });

  function publishable(repository: string, overrides: object = {}) {
    const actions = ['read', 'write'];
    return reached(repository, 'maven', 'local', { actions, canPublish: true, ...overrides });
  }

  it('gives what Maven and Gradle publish with where the token may publish to a local Maven repository', async () => {
    const fixture = await opened(
      tokens({ reachable: [reached('maven', 'maven', 'virtual'), publishable('maven-team')] }),
    );

    expect(text(fixture).replace(/\s+/g, ' ')).toContain(
      'Publish to maven-team, the local Maven repository this token may write to. The settings above are for downloading; these name where mvn deploy and gradle publish send what you build.',
    );
    expect(text(fixture).replace(/\s+/g, ' ')).toContain(
      'The build also needs Gradle’s maven-publish plugin, in its plugins block.',
    );
    expect([
      snippet('the distributionManagement for pom.xml'),
      snippet('the publishing block for build.gradle.kts'),
    ]).toEqual([MAVEN_DISTRIBUTION, GRADLE_PUBLISHING]);
  });

  it('lets Gradle publish over http only on an install reached that way', async () => {
    const clientUrl = 'http://localhost:8080/maven/maven-team';
    await opened(tokens({ reachable: [publishable('maven-team', { clientUrl })] }));

    expect(snippet('the publishing block for build.gradle.kts')).toContain(
      `url = uri("${clientUrl}")\n      isAllowInsecureProtocol = true\n      credentials {`,
    );
  });

  it('offers each local Maven repository the token may publish to, for Maven and Gradle to publish to the one chosen', async () => {
    const fixture = await opened(
      tokens({ reachable: [publishable('maven-a'), publishable('maven-b')] }),
    );
    expect(options('Maven repository to publish to')).toEqual(['maven-a', 'maven-b']);

    choose('Maven repository to publish to', 'maven-b');
    await settled(fixture);

    const url = 'https://vauban.example/maven/maven-b';
    expect(snippet('the distributionManagement for pom.xml')).toContain(`<url>${url}</url>`);
    expect(snippet('the publishing block for build.gradle.kts')).toContain(`uri("${url}")`);
  });

  it('gives Maven and Gradle nothing to publish with where the server says the token may publish nowhere', async () => {
    const actions = ['read', 'write'];
    await opened(tokens({ reachable: [reached('maven-team', 'maven', 'local', { actions })] }));

    expect(control('Copy the distributionManagement for pom.xml')).toBeUndefined();
  });

  function reachedCargo(repository: string, kind: string) {
    const clientUrl = `sparse+https://vauban.example/cargo/${repository}/`;
    return reached(repository, 'cargo', kind, { clientUrl });
  }

  it('gives the config.toml with which Cargo reads a remote repository in place of crates.io', async () => {
    await opened(tokens({ reachable: [reachedCargo('crates-io', 'remote')] }));

    expect(snippet('the crates.io replacement')).toBe(
      '[registries.vauban]\n' +
        'index = "sparse+https://vauban.example/cargo/crates-io/"\n' +
        'credential-provider = "cargo:token"\n' +
        '\n' +
        '[source.crates-io]\n' +
        'replace-with = "vauban"',
    );
  });

  it('gives the config.toml that names a local Cargo repository, and none that replaces crates.io by it', async () => {
    await opened(tokens({ reachable: [reachedCargo('team/crates', 'local')] }));

    expect(snippet('the named registry')).toBe(
      '[registries.vauban-private]\n' +
        'index = "sparse+https://vauban.example/cargo/team/crates/"\n' +
        'credential-provider = "cargo:token"',
    );
    expect(control('Copy the crates.io replacement')).toBeUndefined();
  });

  it('says private crates belong in the named registry, never in the one that replaces crates.io', async () => {
    const fixture = await opened(tokens({ reachable: [reachedCargo('crates-io', 'remote')] }));

    expect(text(fixture).replace(/\s+/g, ' ')).toContain(
      'Private crates belong in a registry of their own name, never in the one that replaces crates.io.',
    );
  });

  it('says which variables Cargo reads the token from, and not that it reads VAUBAN_TOKEN', async () => {
    const fixture = await opened(tokens({ reachable: [reachedCargo('crates-io', 'remote')] }));

    const said = text(fixture);
    expect(said).toContain('CARGO_REGISTRIES_VAUBAN_TOKEN');
    expect(said).toContain('CARGO_REGISTRIES_VAUBAN_PRIVATE_TOKEN');
    expect(said).not.toContain('These read the token from VAUBAN_TOKEN');
    expect(said).not.toContain('This token reaches no repository a client can be pointed at.');
  });

  it('offers each Cargo repository a token reaches, with its kind, for Cargo to read the one chosen', async () => {
    const fixture = await opened(
      tokens({ reachable: [reachedCargo('crates-io', 'remote'), reachedCargo('team', 'local')] }),
    );
    expect(options('Cargo repository')).toEqual(['crates-io — remote', 'team — local']);

    choose('Cargo repository', 'team');
    await settled(fixture);

    expect(snippet('the named registry')).toContain('/cargo/team/"');
  });

  it('points clients at what a token narrowed as ticked would reach', async () => {
    const fixture = await opened(
      tokens({
        reachable: [reached('npm', 'npm', 'virtual'), reached('maven', 'maven', 'virtual')],
        affordances: { mint: MINT, previewReach: PREVIEW_REACH },
      }),
    );

    field('read on maven').click();
    server
      .expectOne({ method: 'POST', url: PREVIEW_REACH.href })
      .flush({ reachable: [reached('maven', 'maven', 'virtual')] }, OK);
    await settled(fixture);

    expect(control('Copy the .npmrc lines')).toBeUndefined();
    expect(control('Copy the settings.xml')).toBeDefined();
  });

  it('never writes the created token into a snippet, and says where they read it from', async () => {
    const reachingNpm = tokens({ reachable: [reached('npm', 'npm', 'virtual')] });
    const fixture = await opened(reachingNpm);

    await minted(fixture, reachingNpm);

    expect(document.querySelector('[aria-labelledby="use"]')?.textContent).not.toContain(
      MINTED.secret,
    );
    expect(text(fixture).replace(/\s+/g, ' ')).toContain(
      'These read the token from VAUBAN_TOKEN, so it never sits in a file: set it to the token above in the shell or CI job that runs them.',
    );
  });

  it('stops saying the lines are copied once another repository changes them', async () => {
    const fixture = await opened(
      tokens({ reachable: [reached('npm-a', 'npm', 'local'), reached('npm-b', 'npm', 'local')] }),
    );
    control('Copy the .npmrc lines')!.click();
    await settled(fixture);
    expect(text(fixture)).toContain('Copied the .npmrc lines.');

    choose('npm repository', 'npm-b');
    await settled(fixture);

    expect(text(fixture)).not.toContain('Copied the .npmrc lines.');
  });

  it('shows the minted secret once, with a copy button that names what it copies', async () => {
    const fixture = await opened();
    await minted(fixture);

    expect(text(fixture)).toContain(MINTED.secret);
    control('Copy the token build-box')!.click();
    expect(clipboard.copy).toHaveBeenCalledWith(MINTED.secret);
  });

  it('fills docker login with the registry and the person’s own name', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('docker login vauban.example -u jordan');
    control('Copy the docker login command')!.click();
    expect(clipboard.copy).toHaveBeenCalledWith('docker login vauban.example -u jordan');
  });

  it('without a registry, says the operator has not named where clients log in', async () => {
    const fixture = await opened(tokens({ registry: null }));

    expect(text(fixture)).toContain('docker login <registry> -u jordan');
    expect(text(fixture)).toContain('The operator has not named where registry clients log in.');
  });

  it('lists what the person can reach', async () => {
    const fixture = await opened();

    const reach = document.querySelector('[aria-labelledby="reach"]')?.textContent ?? '';
    expect(reach).toContain('team-a/api');
    expect(reach).toContain('read');
    expect(reach).toContain('write');
  });

  it('shows what the token would reach as the person ticks, as the server answers', async () => {
    const fixture = await opened(
      tokens({ affordances: { mint: MINT, previewReach: PREVIEW_REACH } }),
    );
    field('read on team-a/api').click();
    await settled(fixture);

    const previewed = server.expectOne({ method: 'POST', url: PREVIEW_REACH.href });
    previewed.flush({ reachable: [{ repository: 'team-a/api', actions: ['read'] }] }, OK);
    await settled(fixture);

    expect(previewed.request.body).toEqual({
      scope: [{ repository: 'team-a/api', action: 'read' }],
    });
    const reach = document.querySelector('[aria-labelledby="reach"]')?.textContent ?? '';
    expect(reach).toContain('read');
    expect(reach).not.toContain('write');
  });

  /** What the section on reach says aloud as it changes, and nothing it only shows. */
  function announced() {
    const reach = document.querySelector('[aria-labelledby="reach"]');
    return Array.from(
      reach?.querySelectorAll('[aria-live]:not([aria-live="off"]), [role="status"]') ?? [],
      (region) => (region.textContent ?? '').replace(/\s+/g, ' ').trim(),
    ).filter((said) => said !== '');
  }

  it('announces nothing of what the token will reach when the page opens', async () => {
    await opened(tokens({ affordances: { mint: MINT, previewReach: PREVIEW_REACH } }));

    expect(announced()).toEqual([]);
  });

  it('says in one sentence what the token will reach once narrowing changes it', async () => {
    const fixture = await opened(
      tokens({ affordances: { mint: MINT, previewReach: PREVIEW_REACH } }),
    );
    field('read on team-a/api').click();
    await settled(fixture);
    server.expectOne({ method: 'POST', url: PREVIEW_REACH.href }).flush(
      {
        reachable: [
          { repository: 'team-a/api', actions: ['read', 'write'] },
          { repository: 'npm', actions: ['read'] },
        ],
      },
      OK,
    );
    await settled(fixture);

    expect(announced()).toEqual([
      'This token will reach team-a/api (read and write) and npm (read).',
    ]);
  });

  it('says a narrowed token will reach no repository when the server answers none', async () => {
    const fixture = await opened(
      tokens({ affordances: { mint: MINT, previewReach: PREVIEW_REACH } }),
    );
    field('read on team-a/api').click();
    await settled(fixture);
    server.expectOne({ method: 'POST', url: PREVIEW_REACH.href }).flush({ reachable: [] }, OK);
    await settled(fixture);

    expect(announced()).toEqual(['This token will reach no repository.']);
  });

  it('pauses between a repository and what the token may do there', async () => {
    await opened();

    const row = document.querySelector('[aria-labelledby="reach"] li')?.textContent ?? '';
    expect(row.replace(/\s+/g, ' ').trim()).toBe('team-a/api: read write');
  });

  it('asks again with no scope once the last tick is cleared', async () => {
    const fixture = await opened(
      tokens({ affordances: { mint: MINT, previewReach: PREVIEW_REACH } }),
    );
    field('read on team-a/api').click();
    await settled(fixture);
    server
      .expectOne({ method: 'POST', url: PREVIEW_REACH.href })
      .flush({ reachable: [{ repository: 'team-a/api', actions: ['read'] }] }, OK);
    await settled(fixture);
    field('read on team-a/api').click();
    await settled(fixture);

    const previewed = server.expectOne({ method: 'POST', url: PREVIEW_REACH.href });
    previewed.flush({ reachable: [{ repository: 'team-a/api', actions: ['read', 'write'] }] }, OK);
    await settled(fixture);

    expect(previewed.request.body).toEqual({});
    const reach = document.querySelector('[aria-labelledby="reach"]')?.textContent ?? '';
    expect(reach).toContain('write');
  });

  it('names the reach as the token’s', async () => {
    await opened();

    const reach = document.querySelector('[aria-labelledby="reach"]');
    expect(reach?.querySelector('h2')?.textContent?.trim()).toBe('3 · What this token will reach');
  });

  it('keeps the reach of the latest ticks when an earlier answer arrives last', async () => {
    const fixture = await opened(
      tokens({
        reachable: [
          { repository: 'team-a/api', actions: ['read', 'write'] },
          { repository: 'team-b/web', actions: ['read'] },
        ],
        affordances: { mint: MINT, previewReach: PREVIEW_REACH },
      }),
    );
    field('read on team-a/api').click();
    await settled(fixture);
    field('read on team-b/web').click();
    await settled(fixture);
    const [earlier, latest] = server.match({ method: 'POST', url: PREVIEW_REACH.href });

    latest.flush(
      {
        reachable: [
          { repository: 'team-a/api', actions: ['read'] },
          { repository: 'team-b/web', actions: ['read'] },
        ],
      },
      OK,
    );
    await settled(fixture);
    earlier.flush({ reachable: [{ repository: 'team-a/api', actions: ['read'] }] }, OK);
    await settled(fixture);

    const reach = document.querySelector('[aria-labelledby="reach"]')?.textContent ?? '';
    expect(reach).toContain('team-b/web');
  });

  it('lists the tokens, a revoked one kept for audit', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('jordan-laptop');
    expect(text(fixture)).toContain('2027-03-01');
    expect(text(fixture)).toContain('old-ci-token');
    expect(text(fixture)).toContain('revoked 2026-06-01kept for audit');
    expect(control('Revoke old-ci-token…')).toBeUndefined();
  });

  it('asks before revoking a token, naming it', async () => {
    const fixture = await opened();

    control('Revoke jordan-laptop…')!.click();
    await settled(fixture);

    expect(document.querySelector('[role="dialog"]')?.textContent).toContain(
      'Revoke the token jordan-laptop?',
    );
  });

  it('keeps a token when asking to revoke it is cancelled', async () => {
    const fixture = await opened();

    control('Revoke jordan-laptop…')!.click();
    await settled(fixture);
    control('Cancel')!.click();
    await settled(fixture);

    expect(document.querySelector('[role="dialog"]')).toBeNull();
    expect(text(fixture)).toContain('2027-03-01');
  });

  it('revokes a token as offered', async () => {
    const fixture = await opened();

    control('Revoke jordan-laptop…')!.click();
    await settled(fixture);
    control('Revoke')!.click();
    await settled(fixture);
    server
      .expectOne({ method: 'DELETE', url: LAPTOP.affordances.revoke.href })
      .flush(null, NO_CONTENT);
    await settled(fixture);
    server.expectOne({ method: 'GET', url: TOKENS.href }).flush(
      tokens({
        tokens: [{ ...LAPTOP, revokedAt: '2026-12-06T13:00:00Z', affordances: { revoke: null } }],
      }),
      OK,
    );
    await settled(fixture);

    expect(text(fixture)).toContain('revoked 2026-12-06kept for audit');
  });

  it('keeps focus with the token once it is revoked, on what its row now says', async () => {
    const fixture = await opened();

    control('Revoke jordan-laptop…')!.click();
    await settled(fixture);
    control('Revoke')!.click();
    await settled(fixture);
    server
      .expectOne({ method: 'DELETE', url: LAPTOP.affordances.revoke.href })
      .flush(null, NO_CONTENT);
    await settled(fixture);
    server.expectOne({ method: 'GET', url: TOKENS.href }).flush(
      tokens({
        tokens: [{ ...LAPTOP, revokedAt: '2026-12-06T13:00:00Z', affordances: { revoke: null } }],
      }),
      OK,
    );
    await settled(fixture);

    expect(document.activeElement).not.toBe(document.body);
    expect(document.activeElement?.textContent?.replace(/\s+/g, ' ').trim()).toMatch(
      /^revoked 2026-12-06kept for audit/,
    );
  });

  it('asks for a fresh proof when the server holds a mint for one, then mints', async () => {
    const fixture = await opened();
    type('Name (required)', 'build-box');

    control('Create token')!.click();
    await settled(fixture);
    server.expectOne({ method: 'POST', url: MINT.href }).flush(
      {
        type: 'urn:vauban:problem:second-factor-proof-required',
        detail: 'Prove it is you again to do this.',
        status: 403,
        affordances: { proveWithPassword: PROVE_WITH_PASSWORD },
      },
      FORBIDDEN,
    );
    await settled(fixture);
    expect(document.querySelector('[role="dialog"]')?.textContent).toContain('To create a token.');
    type('Your password (required)', 'correct horse battery staple');
    control('Confirm')!.click();
    await settled(fixture);
    const proof = server.expectOne({ method: 'POST', url: PROVE_WITH_PASSWORD.href });
    expect(proof.request.body).toEqual({ password: 'correct horse battery staple' });
    proof.flush(null, NO_CONTENT);
    await settled(fixture);
    server.expectOne({ method: 'POST', url: MINT.href }).flush(MINTED, CREATED);
    await settled(fixture);
    server.expectOne(TOKENS.href).flush(tokens(), OK);
    await settled(fixture);

    expect(text(fixture)).toContain('build-box — shown once, here, now');
  });

  /** What describes `described`, as a screen reader reads it. */
  function description(described: HTMLElement) {
    return (described.getAttribute('aria-describedby') ?? '')
      .split(' ')
      .map((id) => document.getElementById(id)?.textContent ?? '')
      .join(' ');
  }

  it('says a name already taken by the name field, which is invalid and holds the focus', async () => {
    const fixture = await opened();
    type('Name (required)', 'build-box');

    control('Create token')!.click();
    await settled(fixture);
    server.expectOne({ method: 'POST', url: MINT.href }).flush(
      {
        type: 'urn:vauban:problem:token-name-taken',
        detail: 'A token of that name is already held, or was.',
        status: 409,
      },
      { status: 409, statusText: 'Refused' },
    );
    await settled(fixture);

    const name = field('Name (required)');
    expect(name.getAttribute('aria-invalid')).toBe('true');
    expect(description(name)).toContain('A token of that name is already held, or was.');
    expect(document.activeElement).toBe(name);
    expect(control('Copy error code')).toBeUndefined();
  });

  it('says a name that breaks the rule by the name field, which is invalid and holds the focus', async () => {
    const fixture = await opened();
    type('Name (required)', 'Dogfood laptop');

    control('Create token')!.click();
    await settled(fixture);
    server.expectOne({ method: 'POST', url: MINT.href }).flush(
      {
        type: 'urn:vauban:problem:token-name-invalid',
        detail: 'A token is named in lowercase.',
        status: 422,
      },
      { status: 422, statusText: 'Refused' },
    );
    await settled(fixture);

    const name = field('Name (required)');
    expect(name.getAttribute('aria-invalid')).toBe('true');
    expect(description(name)).toContain('A token is named in lowercase.');
    expect(document.activeElement).toBe(name);
    expect(control('Copy error code')).toBeUndefined();
  });

  it('puts focus on what is said of the token once it is created', async () => {
    const fixture = await opened();

    await minted(fixture);

    expect(document.activeElement?.textContent?.trim()).toBe('build-box — shown once, here, now');
  });

  it('shows a refused mint in place, with the server’s detail', async () => {
    const fixture = await opened();
    type('Name (required)', 'build-box');

    control('Create token')!.click();
    await settled(fixture);
    server.expectOne({ method: 'POST', url: MINT.href }).flush(
      {
        type: 'urn:vauban:problem:token-expiry-too-long',
        detail: 'A token expires within a year.',
        status: 422,
      },
      { status: 422, statusText: 'Unprocessable Entity' },
    );
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'A token expires within a year.',
    );
    expect(text(fixture)).not.toContain('vbt_');
  });
});
