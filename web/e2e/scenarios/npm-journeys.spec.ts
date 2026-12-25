import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Page } from '@playwright/test';
import type { components } from '@contract';
import { pulledManifest } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  applyDeclaration,
  expect,
  expectAccessible,
  syncAdvisory,
  test,
  untilVerdictInputChangesAreJudged,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/npm-js';
/** An npm repository that enforces policy from the moment it is declared. */
const ENFORCED = 'scenarios/npm-enforced';
const VAUBAN = process.env['VAUBAN_URL'] ?? '';
/** A local npm repository anyone may read, which the remote below pulls through from. */
const UPSTREAM = 'scenarios/npm-upstream';
/** A remote npm repository whose upstream is the one above, as Vauban serves it. */
const MIRROR = 'scenarios/npm-mirror';
/** A virtual npm repository over the remote and the shared local one. */
const VIRTUAL = 'scenarios/npm-all';
/** Where npm reaches the repository: the npm protocol under its own prefix. */
const REGISTRY = `${VAUBAN}/npm/${REPOSITORY}/`;
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };
/** A rule refusing what has a critical finding, which an advisory stating no severity is. */
const CRITICAL = (id: string) => `
[[rules]]
id = "${id}"
author = "${OPERATOR}"
modified_at = "2026-12-21T00:00:00Z"

[rules.rule]
kind = "severity_threshold"
minimum = "critical"
`;

/** What the real npm CLI said, as a person at a terminal would read it. */
interface Said {
  readonly status: number | null;
  /** What it printed for a program to read. */
  readonly printed: string;
  /** Everything it said, errors included. */
  readonly out: string;
}

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(
    [
      `${REPOSITORY};ecosystem=npm;read=${OPERATOR};write=${OPERATOR}`,
      `${ENFORCED};ecosystem=npm;read=${OPERATOR};write=${OPERATOR};enforce`,
      `${UPSTREAM};ecosystem=npm;anonymous-read;read=${OPERATOR};write=${OPERATOR}`,
      `${MIRROR}=${VAUBAN}/npm/${UPSTREAM};ecosystem=npm;read=${OPERATOR}`,
      `${VIRTUAL}=[${MIRROR}+${REPOSITORY}];ecosystem=npm;read=${OPERATOR}`,
    ].join(','),
  );
}

/** A Vauban token the signed-in operator creates, as a person does on Get set up. */
async function vaubanToken(page: Page): Promise<string> {
  const created = await page.request.post('/api/tokens', {
    headers: SAME_ORIGIN,
    data: { name: `npm-${Date.now()}`, expiresInDays: 1 },
  });
  expect(created.status(), await created.text()).toBe(201);
  return ((await created.json()) as { secret: string }).secret;
}

/**
 * A developer's npm, its .npmrc pointing at `repository` with `credential`: the operator's Vauban
 * token in the repository the journeys share, unless named.
 */
async function developersNpm(
  page: Page,
  { credential, repository = REPOSITORY }: { credential?: string; repository?: string } = {},
): Promise<(args: string[], cwd: string) => Said> {
  credential ??= await vaubanToken(page);
  const registry = `${VAUBAN}/npm/${repository}/`;
  const npmrc = join(mkdtempSync(join(tmpdir(), 'scenarios-npmrc-')), '.npmrc');
  writeFileSync(
    npmrc,
    `registry=${registry}\n${registry.replace(/^https?:/, '')}:_authToken=${credential}\n`,
  );
  return (args, cwd) => {
    const ran = spawnSync('npm', args, {
      cwd,
      encoding: 'utf8',
      env: {
        ...process.env,
        npm_config_userconfig: npmrc,
        npm_config_cache: mkdtempSync(join(tmpdir(), 'scenarios-npm-cache-')),
        npm_config_noproxy: '*',
        HTTPS_PROXY: '',
        HTTP_PROXY: '',
        https_proxy: '',
        http_proxy: '',
      },
    });
    return { status: ran.status, printed: ran.stdout, out: `${ran.stdout}\n${ran.stderr}` };
  };
}

/** A package a developer has written, ready to publish: `name`@`version`, with `content`. */
function written(name: string, version: string, content = 'module.exports = 1;\n'): string {
  const directory = mkdtempSync(join(tmpdir(), 'scenarios-package-'));
  writeFileSync(
    join(directory, 'package.json'),
    JSON.stringify({ name, version, main: 'index.js' }),
  );
  writeFileSync(join(directory, 'index.js'), content);
  return directory;
}

/** A package written as `written` does, carrying `bundled`@1.0.0 in its tarball. */
function writtenBundling(name: string, bundled: string): string {
  const directory = written(name, '1.0.0');
  writeFileSync(
    join(directory, 'package.json'),
    JSON.stringify({
      name,
      version: '1.0.0',
      main: 'index.js',
      dependencies: { [bundled]: '1.0.0' },
      bundleDependencies: [bundled],
    }),
  );
  const dependency = join(directory, 'node_modules', bundled);
  mkdirSync(dependency, { recursive: true });
  writeFileSync(
    join(dependency, 'package.json'),
    JSON.stringify({ name: bundled, version: '1.0.0' }),
  );
  return directory;
}

/** A name no earlier run published. */
function newPackageName(): string {
  return `scenarios-npm-${Date.now()}`;
}

/** A project directory a developer installs into. */
function project(): string {
  const directory = mkdtempSync(join(tmpdir(), 'scenarios-project-'));
  writeFileSync(
    join(directory, 'package.json'),
    JSON.stringify({ name: 'project', private: true }),
  );
  return directory;
}

/**
 * Publishes on the scenarios' feed an advisory affecting every version of the npm package `name`
 * before 1.0.1, and names it.
 */
function advisedAgainst(name: string): string {
  const id = `SCENARIOS-NPM-${Date.now()}`;
  syncAdvisory({
    id,
    modified: new Date().toISOString(),
    summary: `A flaw in ${name} that 1.0.1 fixes.`,
    affected: [
      {
        package: { ecosystem: 'npm', name },
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.1' }] }],
      },
    ],
  });
  return id;
}

async function inForce(page: Page): Promise<{ etag: string; text: string }> {
  const answer = await page.request.get('/api/policy');
  return {
    etag: answer.headers()['etag'] ?? '',
    text: ((await answer.json()) as { text: string }).text,
  };
}

/** Saves `text` as the policy in force through the API. */
async function saved(page: Page, text: string): Promise<void> {
  const answer = await page.request.put('/api/policy', {
    headers: {
      ...SAME_ORIGIN,
      'if-match': (await inForce(page)).etag,
      'content-type': 'text/plain',
    },
    data: text,
  });
  expect([200, 204], await answer.text()).toContain(answer.status());
}

/** Runs `act` while a rule refuses what has a critical finding, then puts the policy back. */
async function whileCriticalIsRefused(page: Page, act: () => Promise<void>): Promise<void> {
  const { text } = await inForce(page);
  await saved(page, text + CRITICAL(`critical-${Date.now()}`));
  try {
    await untilVerdictInputChangesAreJudged();
    await act();
  } finally {
    await saved(page, text);
    await untilVerdictInputChangesAreJudged();
  }
}

/** Installs `spec` until npm is refused, as a judgement catching up leaves it, and says what npm said. */
async function refusedInstall(
  npm: (args: string[], cwd: string) => Said,
  spec: string,
): Promise<Said> {
  let said: Said = { status: null, printed: '', out: '' };
  await expect
    .poll(
      () => {
        said = npm(['install', spec], project());
        return said.status;
      },
      { timeout: 60_000 },
    )
    .not.toBe(0);
  return said;
}

test('an administrator declares an npm repository, and npm answers from it', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page);

  const read = await page.request.get(`/api/repositories/${REPOSITORY}`);
  const pinged = npm(['ping'], tmpdir());

  expect(((await read.json()) as { ecosystem: string }).ecosystem).toBe('npm');
  expect(pinged.status, pinged.out).toBe(0);
});

test('an npm repository is out of an OCI client’s reach', async ({ page }) => {
  await signedIn(page);

  const pulled = await pulledManifest(page.request, OPERATOR, REPOSITORY, 'latest');

  expect(pulled.status).toBe(404);
});

test('a developer publishes a version, and npm reads back the integrity it published', async ({
  page,
}) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const name = newPackageName();
  const directory = written(name, '1.0.0');
  const packed = JSON.parse(npm(['pack', '--dry-run', '--json'], directory).printed) as {
    integrity: string;
  }[];

  const published = npm(['publish'], directory);
  const viewed = npm(['view', `${name}@1.0.0`, 'dist.integrity'], tmpdir());

  expect(published.status, published.out).toBe(0);
  expect(viewed.printed.trim()).toBe(packed[0]?.integrity);
});

test('publishing a version already published is refused', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const directory = written(newPackageName(), '1.0.0');
  expect(npm(['publish'], directory).status).toBe(0);

  const again = npm(['publish'], directory);

  expect(again.status).not.toBe(0);
  expect(again.out).toContain('cannot publish over the previously published versions');
});

test('another tarball under a version already published is refused', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const name = newPackageName();
  expect(npm(['publish'], written(name, '1.0.0')).status).toBe(0);

  const other = npm(['publish'], written(name, '1.0.0', 'module.exports = 2;\n'));

  expect(other.status).not.toBe(0);
  expect(other.out).toContain('cannot publish over the previously published versions');
});

test('a publication whose tarball does not match its integrity is refused', async ({ page }) => {
  await signedIn(page);
  const credential = await vaubanToken(page);
  const name = newPackageName();
  const tarball = Buffer.from('not the tarball the integrity names');

  const published = await page.request.put(`/npm/${REPOSITORY}/${name}`, {
    headers: { authorization: `Bearer ${credential}`, 'content-type': 'application/json' },
    data: {
      name,
      'dist-tags': { latest: '1.0.0' },
      versions: {
        '1.0.0': {
          name,
          version: '1.0.0',
          dist: { integrity: `sha512-${Buffer.alloc(64).toString('base64')}` },
        },
      },
      _attachments: {
        [`${name}-1.0.0.tgz`]: {
          content_type: 'application/octet-stream',
          data: tarball.toString('base64'),
          length: tarball.length,
        },
      },
    },
  });

  expect(published.status()).toBe(400);
});

test('a developer installs a published version by its name and version', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const name = newPackageName();
  expect(npm(['publish'], written(name, '1.0.0')).status).toBe(0);
  const project = mkdtempSync(join(tmpdir(), 'scenarios-project-'));
  writeFileSync(join(project, 'package.json'), JSON.stringify({ name: 'project', private: true }));

  const installed = npm(['install', `${name}@1.0.0`], project);

  expect(installed.status, installed.out).toBe(0);
  const kept = JSON.parse(
    readFileSync(join(project, 'node_modules', name, 'package.json'), 'utf8'),
  ) as { version: string };
  expect(kept.version).toBe('1.0.0');
});

test('a scoped package is published, and installed by its scoped name', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const name = `@scenarios/${newPackageName()}`;
  expect(npm(['publish', '--access', 'public'], written(name, '1.0.0')).status).toBe(0);
  const project = mkdtempSync(join(tmpdir(), 'scenarios-project-'));
  writeFileSync(join(project, 'package.json'), JSON.stringify({ name: 'project', private: true }));

  const installed = npm(['install', `${name}@1.0.0`], project);

  expect(installed.status, installed.out).toBe(0);
  const kept = JSON.parse(
    readFileSync(join(project, 'node_modules', name, 'package.json'), 'utf8'),
  ) as { version: string };
  expect(kept.version).toBe('1.0.0');
});

test('a dist-tag is set, listed and removed through npm', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const name = newPackageName();
  expect(npm(['publish'], written(name, '1.0.0')).status).toBe(0);

  const added = npm(['dist-tag', 'add', `${name}@1.0.0`, 'next'], tmpdir());
  const listed = npm(['dist-tag', 'ls', name], tmpdir());
  const removed = npm(['dist-tag', 'rm', name, 'next'], tmpdir());
  const left = npm(['dist-tag', 'ls', name], tmpdir());

  expect(added.status, added.out).toBe(0);
  expect(listed.printed).toContain('next: 1.0.0');
  expect(removed.status, removed.out).toBe(0);
  expect(left.printed).not.toContain('next:');
});

test('the audit record names the package and the tag a dist-tag change moved', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const name = newPackageName();
  expect(npm(['publish'], written(name, '1.0.0')).status).toBe(0);
  expect(npm(['dist-tag', 'add', `${name}@1.0.0`, 'next'], tmpdir()).status).toBe(0);

  await page.goto('/supply/audit');

  await expect(
    page
      .getByRole('row')
      .filter({ hasText: `package ${name}` })
      .filter({ hasText: 'tag next' }),
  ).toBeVisible();
});

test('npm ping is answered without a credential', async () => {
  const pinged = spawnSync('npm', ['ping', '--registry', REGISTRY], {
    encoding: 'utf8',
    env: {
      ...process.env,
      npm_config_userconfig: join(mkdtempSync(join(tmpdir(), 'scenarios-npmrc-')), '.npmrc'),
      npm_config_noproxy: '*',
      HTTPS_PROXY: '',
      HTTP_PROXY: '',
      https_proxy: '',
      http_proxy: '',
    },
  });

  expect(pinged.status, `${pinged.stdout}\n${pinged.stderr}`).toBe(0);
});

test('a deprecated version stays installable, and npm warns it is deprecated', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const name = newPackageName();
  expect(npm(['publish'], written(name, '1.0.0')).status).toBe(0);
  const project = mkdtempSync(join(tmpdir(), 'scenarios-project-'));
  writeFileSync(join(project, 'package.json'), JSON.stringify({ name: 'project', private: true }));

  const deprecated = npm(['deprecate', `${name}@1.0.0`, 'Use 2.0.0 instead.'], tmpdir());
  const installed = npm(['install', `${name}@1.0.0`], project);

  expect(deprecated.status, deprecated.out).toBe(0);
  expect(installed.status, installed.out).toBe(0);
  expect(installed.out).toContain('Use 2.0.0 instead.');
});

test('unpublishing a version is refused, and the version stays installable', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const name = newPackageName();
  expect(npm(['publish'], written(name, '1.0.0')).status).toBe(0);

  const unpublished = npm(['unpublish', `${name}@1.0.0`, '--force'], tmpdir());

  expect(unpublished.status).not.toBe(0);
  expect(unpublished.out).toContain(
    'this registry changes no published package through a revision',
  );
  expect(npm(['view', `${name}@1.0.0`, 'version'], tmpdir()).printed.trim()).toBe('1.0.0');
});

test('adding an npm owner is refused, since access is granted by declaration', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const name = newPackageName();
  expect(npm(['publish'], written(name, '1.0.0')).status).toBe(0);

  const owned = npm(['owner', 'add', 'someone', name], tmpdir());

  expect(owned.status).not.toBe(0);
  expect(owned.out).toContain('access is granted by declaration, not by npm owner');
});

test('a developer whose .npmrc holds only a Vauban token is named by npm whoami', async ({
  page,
}) => {
  await signedIn(page);
  const npm = await developersNpm(page);

  const named = npm(['whoami'], tmpdir());

  expect(named.status, named.out).toBe(0);
  expect(named.printed.trim()).toBe(OPERATOR);
});

test('npm signs in with the .npmrc lines Get set up gives, the token in VAUBAN_TOKEN', async ({
  page,
}) => {
  await signedIn(page);
  const token = await vaubanToken(page);
  await page.goto('/supply/settings/tokens');
  await expect(
    page.getByText(
      `npm, pnpm and Yarn read through ${VIRTUAL}, the one virtual npm repository this token reaches.`,
    ),
  ).toBeVisible();
  await expectAccessible(page, 'Get set up, npm');
  const npmrc = join(mkdtempSync(join(tmpdir(), 'scenarios-npmrc-')), '.npmrc');
  writeFileSync(npmrc, (await page.getByText(/^registry=/).textContent()) ?? '');

  const named = spawnSync('npm', ['whoami'], {
    encoding: 'utf8',
    env: {
      ...process.env,
      npm_config_userconfig: npmrc,
      npm_config_noproxy: '*',
      VAUBAN_TOKEN: token,
    },
  });

  expect(named.status, named.stderr).toBe(0);
  expect(named.stdout.trim()).toBe(OPERATOR);
});

test('npm publishes to a local repository with the lines Get set up gives', async ({ page }) => {
  await signedIn(page);
  const token = await vaubanToken(page);
  await page.goto('/supply/settings/tokens');
  await page.getByLabel('npm repository to publish to').selectOption(REPOSITORY);
  const npmrc = join(mkdtempSync(join(tmpdir(), 'scenarios-npmrc-')), '.npmrc');
  const read = (await page.getByText(/^registry=/).textContent()) ?? '';
  const publishing =
    (await page.getByText(new RegExp(`/npm/${REPOSITORY}/:_authToken=`)).textContent()) ?? '';
  writeFileSync(npmrc, `${read}\n${publishing}\n`);
  const name = newPackageName();
  const directory = written(name, '1.0.0');
  const publishConfig = (await page.getByText(/^"publishConfig"/).textContent()) ?? '';
  writeFileSync(
    join(directory, 'package.json'),
    `{ "name": "${name}", "version": "1.0.0", "main": "index.js", ${publishConfig} }`,
  );

  const published = spawnSync('npm', ['publish'], {
    cwd: directory,
    encoding: 'utf8',
    env: {
      ...process.env,
      npm_config_userconfig: npmrc,
      npm_config_cache: mkdtempSync(join(tmpdir(), 'scenarios-npm-cache-')),
      npm_config_noproxy: '*',
      VAUBAN_TOKEN: token,
    },
  });

  expect(published.status, published.stderr).toBe(0);
});

test('a token Vauban does not know is refused in npm’s form', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page, { credential: 'not-a-token-vauban-issued' });

  const named = npm(['whoami'], tmpdir());

  expect(named.status).not.toBe(0);
  expect(named.out).toContain('E401');
});

test('a token shaped as Vauban issues them but never issued is refused in npm’s form', async ({
  page,
}) => {
  await signedIn(page);
  const npm = await developersNpm(page, { credential: randomBytes(32).toString('base64url') });

  const named = npm(['whoami'], tmpdir());

  expect(named.status).not.toBe(0);
  expect(named.out).toContain('E401');
});

test('an enforcing npm repository serves a version no finding refuses', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page, { repository: ENFORCED });
  const name = newPackageName();
  expect(npm(['publish'], written(name, '1.0.0')).status).toBe(0);

  const installed = npm(['install', `${name}@1.0.0`], project());

  expect(installed.status, installed.out).toBe(0);
});

test('a version an advisory affects is refused by npm install with npm’s 403 and its denial', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedIn(page);
  const npm = await developersNpm(page, { repository: ENFORCED });
  const name = newPackageName();
  expect(npm(['publish'], written(name, '1.0.0')).status).toBe(0);

  await whileCriticalIsRefused(page, async () => {
    advisedAgainst(name);
    const refused = await refusedInstall(npm, `${name}@1.0.0`);

    expect(refused.out).toContain('E403');
    expect(refused.out).toMatch(/\/supply\/denials\/\S+/);
  });
});

test('a scoped version an advisory affects is refused by npm install with npm’s 403', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedIn(page);
  const npm = await developersNpm(page, { repository: ENFORCED });
  const name = `@scenarios/${newPackageName()}`;
  expect(npm(['publish', '--access', 'public'], written(name, '1.0.0')).status).toBe(0);

  await whileCriticalIsRefused(page, async () => {
    advisedAgainst(name);
    const refused = await refusedInstall(npm, `${name}@1.0.0`);

    expect(refused.out).toContain('E403');
    expect(refused.out).toMatch(/\/supply\/denials\/\S+/);
  });
});

test('a version bundling a dependency an advisory affects is refused by npm install', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedIn(page);
  const npm = await developersNpm(page, { repository: ENFORCED });
  const name = newPackageName();
  const bundled = `${name}-bundled`;
  expect(npm(['publish'], writtenBundling(name, bundled)).status).toBe(0);

  await whileCriticalIsRefused(page, async () => {
    advisedAgainst(bundled);
    const refused = await refusedInstall(npm, `${name}@1.0.0`);

    expect(refused.out).toContain('E403');
    expect(refused.out).toMatch(/\/supply\/denials\/\S+/);
  });
});

/** The tarball at `path`, served once its composition is recorded and judged. */
async function tarballOnceJudged(page: Page, credential: string, path: string): Promise<Buffer> {
  const download = () =>
    page.request.get(`/npm/${ENFORCED}/${path}`, {
      headers: { authorization: `Bearer ${credential}` },
    });
  await expect.poll(async () => (await download()).status(), { timeout: 60_000 }).toBe(200);
  return (await download()).body();
}

test('the denial an npm install is refused with opens, and the tarball’s verdict reads', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedIn(page);
  const credential = await vaubanToken(page);
  const npm = await developersNpm(page, { credential, repository: ENFORCED });
  const name = newPackageName();
  expect(npm(['publish'], written(name, '1.0.0')).status).toBe(0);
  const tarball = await tarballOnceJudged(page, credential, `${name}/-/${name}-1.0.0.tgz`);
  const digest = `sha256:${createHash('sha256').update(tarball).digest('hex')}`;

  await whileCriticalIsRefused(page, async () => {
    const advisory = advisedAgainst(name);
    const refused = await refusedInstall(npm, `${name}@1.0.0`);
    const verdict = await page.request.get(
      `/api/verdict?repository=${encodeURIComponent(ENFORCED)}&reference=${encodeURIComponent(digest)}`,
    );
    await page.goto(refused.out.match(/\/supply\/denials\/[\w-]+/)?.[0] ?? '');

    expect(verdict.status(), await verdict.text()).toBe(200);
    const judged = (await verdict.json()) as components['schemas']['RepositoryVerdictView'];
    expect(judged.verdict).toBe('non-compliant');
    expect(judged.findings.map((finding) => finding.advisory)).toContain(advisory);
    await expect(page.getByText('This refusal still stands.')).toBeVisible();
    await expectAccessible(page, 'Denial, npm install refused');
  });
});

test('through a virtual repository, a package held locally is installed from there, not upstream', async ({
  page,
}) => {
  await signedIn(page);
  const credential = await vaubanToken(page);
  const upstream = await developersNpm(page, { credential, repository: UPSTREAM });
  const local = await developersNpm(page, { credential });
  const virtual = await developersNpm(page, { credential, repository: VIRTUAL });
  const name = newPackageName();
  expect(
    upstream(['publish'], written(name, '1.0.0', "module.exports = 'upstream';\n")).status,
  ).toBe(0);
  expect(
    upstream(['publish'], written(name, '2.0.0', "module.exports = 'upstream';\n")).status,
  ).toBe(0);
  expect(local(['publish'], written(name, '1.0.0', "module.exports = 'local';\n")).status).toBe(0);
  const directory = project();

  const installed = virtual(['install', `${name}@1.0.0`], directory);
  const listed = virtual(['view', name, 'versions', '--json'], tmpdir());

  expect(installed.status, installed.out).toBe(0);
  expect(readFileSync(join(directory, 'node_modules', name, 'index.js'), 'utf8')).toContain(
    'local',
  );
  expect([JSON.parse(listed.printed)].flat()).toEqual(['1.0.0']);
});

test('through a virtual repository, a package only upstream holds is pulled through its remote', async ({
  page,
}) => {
  await signedIn(page);
  const credential = await vaubanToken(page);
  const upstream = await developersNpm(page, { credential, repository: UPSTREAM });
  const virtual = await developersNpm(page, { credential, repository: VIRTUAL });
  const name = newPackageName();
  expect(
    upstream(['publish'], written(name, '1.0.0', "module.exports = 'upstream';\n")).status,
  ).toBe(0);
  const directory = project();

  const installed = virtual(['install', `${name}@1.0.0`], directory);

  expect(installed.status, installed.out).toBe(0);
  expect(readFileSync(join(directory, 'node_modules', name, 'index.js'), 'utf8')).toContain(
    'upstream',
  );
});

test('a published version is listed and titled by its package and version, with no promotion', async ({
  page,
}) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const name = `@scenarios/${newPackageName()}`;
  expect(npm(['publish', '--access', 'public'], written(name, '1.0.0')).status).toBe(0);

  await page.goto(`/supply/artefacts?q=${encodeURIComponent(name)}`);

  const listed = page.getByRole('row').filter({ hasText: `${name}@1.0.0` });
  await expect(listed).toContainText(`npm package tarball · in ${REPOSITORY}`);
  await expect(listed).toContainText('latest');
  await expectAccessible(page, 'Artefacts, an npm version');

  await listed.getByRole('link', { name: `${name}@1.0.0` }).click();

  await expect(page.getByRole('heading', { level: 1, name: `${name}@1.0.0` })).toBeVisible();
  await expect(page.getByText('npm package tarball')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Promotion' })).toHaveCount(0);
  await expectAccessible(page, 'Artefact, an npm version');
});

test('a person narrows the artefacts to npm, and finds them so when they come back', async ({
  page,
}) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const name = `@scenarios/${newPackageName()}`;
  expect(npm(['publish', '--access', 'public'], written(name, '1.0.0')).status).toBe(0);
  await page.goto('/supply/artefacts');

  await page.getByLabel('Ecosystem', { exact: true }).selectOption('npm');
  await page.getByRole('button', { name: 'Filter' }).click();

  await expect(page.getByText('Showing artefacts from npm, newest push first.')).toBeVisible();
  await expect(page).toHaveURL(/\/supply\/artefacts\?ecosystem=npm$/);

  await page.reload();

  await expect(page.getByText('Showing artefacts from npm, newest push first.')).toBeVisible();
  await expect(page.getByRole('row').filter({ hasText: `${name}@1.0.0` })).toBeVisible();
});

test('a published version says Vauban does not read provenance for its kind', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const name = `@scenarios/${newPackageName()}`;
  expect(npm(['publish', '--access', 'public'], written(name, '1.0.0')).status).toBe(0);
  await page.goto(`/supply/artefacts?q=${encodeURIComponent(name)}`);
  await page.getByRole('link', { name: `${name}@1.0.0` }).click();

  await page.getByRole('tab', { name: 'Provenance' }).click();

  await expect(
    page.getByText('Vauban does not read provenance for this kind of artefact.'),
  ).toBeVisible();
  await expectAccessible(page, 'Artefact, an npm version, its provenance');
});

test('a published version says Vauban does not read signatures for its kind', async ({ page }) => {
  await signedIn(page);
  const npm = await developersNpm(page);
  const name = `@scenarios/${newPackageName()}`;
  expect(npm(['publish', '--access', 'public'], written(name, '1.0.0')).status).toBe(0);
  await page.goto(`/supply/artefacts?q=${encodeURIComponent(name)}`);
  await page.getByRole('link', { name: `${name}@1.0.0` }).click();

  await page.getByRole('tab', { name: 'Provenance' }).click();

  await expect(
    page.getByText('Vauban does not read signatures for this kind of artefact.'),
  ).toBeVisible();
  await expectAccessible(page, 'Artefact, an npm version, its signatures');
});
