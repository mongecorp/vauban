import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Page } from '@playwright/test';
import { pulledManifest, pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  announced,
  applyDeclaration,
  expect,
  expectAccessible,
  listenForAnnouncements,
  syncAdvisory,
  test,
  untilVerdictInputChangesAreJudged,
  untilWorkHasCaughtUp,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const VAUBAN = process.env['VAUBAN_URL'] ?? '';
const REGISTRY = new URL(VAUBAN).host;
/** Where artefacts are pushed before they are promoted. */
const STAGING = 'scenarios/promotion-staging';
/** Where promotions go: policy is enforced there, and a tag once set never moves. */
const RELEASE = 'scenarios/promotion-release';
/** A repository anyone may read, which the remote below pulls through from. */
const ORIGIN = 'scenarios/promotion-origin';
/** A remote whose upstream is the repository above, as Vauban serves it. */
const MIRROR = 'scenarios/promotion-mirror';
/** A package no advisory of the scenarios' feed affects. */
const CLEAN = { name: 'scenarios-clean-lib', version: '1.0' };
/** A builder of the scenarios' own: not every Docker daemon's default one attaches an SBOM. */
const ATTESTING_BUILDER = 'scenarios-attesting';
const DOCKER = { ...process.env, DOCKER_CONFIG: mkdtempSync(join(tmpdir(), 'scenarios-docker-')) };

function docker(args: string[], input?: string): void {
  execFileSync('docker', args, { input, env: DOCKER, stdio: ['pipe', 'inherit', 'inherit'] });
}

/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };
/** A rule refusing what has a critical finding, which an advisory stating no severity is. */
const CRITICAL = (id: string) => `
[[rules]]
id = "${id}"
author = "${OPERATOR}"
modified_at = "2026-12-22T00:00:00Z"

[rules.rule]
kind = "severity_threshold"
minimum = "critical"
`;

async function inForce(page: Page): Promise<{ etag: string; text: string }> {
  const answer = await page.request.get('/api/policy');
  return {
    etag: answer.headers()['etag'] ?? '',
    text: ((await answer.json()) as { text: string }).text,
  };
}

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

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(
    [
      `${STAGING};read=${OPERATOR};write=${OPERATOR}`,
      `${RELEASE};immutable;read=${OPERATOR};promote=${OPERATOR};enforce`,
      `${ORIGIN};anonymous-read;read=${OPERATOR};write=${OPERATOR}`,
      `${MIRROR}=${VAUBAN}/${ORIGIN};read=${OPERATOR}`,
    ].join(','),
  );
}

async function dockerLoggedIn(page: Page): Promise<void> {
  const created = await page.request.post('/api/tokens', {
    headers: { 'sec-fetch-site': 'same-origin' },
    data: { name: `promotion-${Date.now()}`, expiresInDays: 1 },
  });
  const { secret } = (await created.json()) as { secret: string };
  docker(['login', REGISTRY, '--username', OPERATOR, '--password-stdin'], secret);
}

/** The files `image` is built from: a Debian 12 root holding `held` and `more` clean packages. */
function contextOf(image: string, held: typeof CLEAN, more = 0): string {
  const context = mkdtempSync(join(tmpdir(), 'scenarios-promotion-'));
  mkdirSync(join(context, 'etc'));
  mkdirSync(join(context, 'var/lib/dpkg'), { recursive: true });
  writeFileSync(join(context, 'etc/os-release'), 'ID=debian\nVERSION_ID="12"\n');
  writeFileSync(join(context, 'etc/scenarios-marker'), image);
  const fillers = Array.from({ length: more }, (_, n) => ({
    name: `scenarios-filler-${n}`,
    version: '1.0',
  }));
  writeFileSync(
    join(context, 'var/lib/dpkg/status'),
    [held, ...fillers]
      .map(
        ({ name, version }) =>
          `Package: ${name}\nStatus: install ok installed\nVersion: ${version}\n`,
      )
      .join('\n'),
  );
  writeFileSync(join(context, 'Dockerfile'), 'FROM scratch\nCOPY etc /etc\nCOPY var /var\n');
  return context;
}

/** Builds `image` for `platform` with Docker's own builder. */
function built(image: string, platform = 'linux/amd64', held = CLEAN): void {
  docker(['build', '--quiet', '--platform', platform, '--tag', image, contextOf(image, held)]);
}

/** The image the gates pin under `name`. */
function pinned(name: string): string {
  return execFileSync('just', ['image', name]).toString().trim();
}

/** Builds and pushes `image` with an SBOM and full provenance, its root holding `more` packages. */
function pushedWithAttestations(image: string, more = 0): void {
  docker([
    'buildx',
    'build',
    '--quiet',
    '--push',
    '--builder',
    ATTESTING_BUILDER,
    '--platform',
    'linux/amd64',
    `--sbom=generator=${pinned('sbom-scanner')}`,
    '--provenance=mode=max',
    '--tag',
    image,
    contextOf(image, CLEAN, more),
  ]);
}

/** The digest `tag` names in `repository`, as the artefacts address resolves it. */
async function digestOf(page: Page, repository: string, tag: string): Promise<string> {
  const answer = await page.request.get(
    `/api/artefacts/resolve?repository=${encodeURIComponent(repository)}&tag=${encodeURIComponent(tag)}`,
    { maxRedirects: 0 },
  );
  expect(answer.status(), await answer.text()).toBe(303);
  return decodeURIComponent((answer.headers()['location'] ?? '').split('/').pop() ?? '');
}

/** Promotes `digest` from `from` into the release repository through its page, as `tag`. */
async function promoted(page: Page, digest: string, from: string, tag: string): Promise<void> {
  await untilWorkHasCaughtUp();
  await page.goto(`/supply/artefacts/${digest}`);
  const source = page
    .locator('div')
    .filter({ has: page.getByText(`From ${from}`, { exact: true }) })
    .last();
  await source.getByRole('button', { name: `Promote into ${RELEASE}` }).click();
  const dialog = page.getByRole('dialog', { name: `Promote from ${from} into ${RELEASE}?` });
  await dialog.getByLabel(`Tag in ${RELEASE}`).fill(tag);
  await listenForAnnouncements(page);
  await dialog.getByRole('button', { name: 'Promote', exact: true }).click();
  await expect(page.getByText(`Promoted into ${RELEASE} as ${tag}.`)).toBeVisible({
    timeout: 30_000,
  });
  await expect.poll(() => announced(page)).toBe(`Promoted into ${RELEASE} as ${tag}.`);
  await expectAccessible(page, 'Artefact, promoted');
}

test('a single-platform image is promoted into an enforcing repository', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  const digest = await pushedImage(page.request, OPERATOR, STAGING, `single-${Date.now()}`, [
    CLEAN,
  ]);
  const tag = `single-${Date.now()}`;

  await promoted(page, digest, STAGING, tag);

  expect((await pulledManifest(page.request, OPERATOR, RELEASE, tag)).status).toBe(200);
});

test('an image built by Docker, with the attestation buildkit adds, is promoted', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedIn(page);
  await dockerLoggedIn(page);
  const source = `buildkit-${Date.now()}`;
  built(`${REGISTRY}/${STAGING}:${source}`);
  docker(['push', '--quiet', `${REGISTRY}/${STAGING}:${source}`]);
  const tag = `buildkit-${Date.now()}`;

  await promoted(page, await digestOf(page, STAGING, source), STAGING, tag);

  docker(['pull', '--quiet', `${REGISTRY}/${RELEASE}:${tag}`]);
});

test.describe('built with attestations', () => {
  test.beforeAll(() => {
    docker([
      'buildx',
      'create',
      '--name',
      ATTESTING_BUILDER,
      '--driver',
      'docker-container',
      '--driver-opt',
      `network=host,image=${pinned('buildkit')}`,
    ]);
  });

  test.afterAll(() => docker(['buildx', 'rm', ATTESTING_BUILDER]));

  test('an image with an SBOM and full provenance attached is promoted', async ({ page }) => {
    test.setTimeout(240_000);
    await signedIn(page);
    await dockerLoggedIn(page);
    const source = `attested-${Date.now()}`;
    pushedWithAttestations(`${REGISTRY}/${STAGING}:${source}`);
    const tag = `attested-${Date.now()}`;

    await promoted(page, await digestOf(page, STAGING, source), STAGING, tag);

    docker(['pull', '--quiet', `${REGISTRY}/${RELEASE}:${tag}`]);
  });

  test('an image whose SBOM attestation is over 16 MiB is promoted', async ({ page }) => {
    test.setTimeout(300_000);
    await signedIn(page);
    await dockerLoggedIn(page);
    const source = `large-attestation-${Date.now()}`;
    pushedWithAttestations(`${REGISTRY}/${STAGING}:${source}`, 7_200);
    const tag = `large-attestation-${Date.now()}`;

    await promoted(page, await digestOf(page, STAGING, source), STAGING, tag);

    docker(['pull', '--quiet', `${REGISTRY}/${RELEASE}:${tag}`]);
  });
});

test('a multi-arch image is promoted', async ({ page }) => {
  test.setTimeout(240_000);
  await signedIn(page);
  await dockerLoggedIn(page);
  const stamp = Date.now();
  const amd64 = `${REGISTRY}/${STAGING}:amd64-${stamp}`;
  const arm64 = `${REGISTRY}/${STAGING}:arm64-${stamp}`;
  built(amd64, 'linux/amd64');
  built(arm64, 'linux/arm64');
  docker(['push', '--quiet', amd64]);
  docker(['push', '--quiet', arm64]);
  docker([
    'buildx',
    'imagetools',
    'create',
    '--tag',
    `${REGISTRY}/${STAGING}:multi-${stamp}`,
    amd64,
    arm64,
  ]);
  const tag = `multi-${stamp}`;

  await promoted(page, await digestOf(page, STAGING, `multi-${stamp}`), STAGING, tag);

  docker(['pull', '--quiet', `${REGISTRY}/${RELEASE}:${tag}`]);
});

test('an image pulled through a remote is promoted from it', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  const source = `through-${Date.now()}`;
  const digest = await pushedImage(page.request, OPERATOR, ORIGIN, source, [CLEAN]);
  expect((await pulledManifest(page.request, OPERATOR, MIRROR, source)).status).toBe(200);
  const tag = `through-${Date.now()}`;

  await promoted(page, digest, MIRROR, tag);

  expect((await pulledManifest(page.request, OPERATOR, RELEASE, tag)).status).toBe(200);
});

test.describe('refused by policy', () => {
  test.use({ refusals: ['403 POST /api/promotions'] });

  test('a multi-arch image one platform of which policy refuses is not promoted, and the platform is named', async ({
    page,
  }) => {
    test.setTimeout(300_000);
    await signedIn(page);
    await dockerLoggedIn(page);
    const stamp = Date.now();
    const flawed = { name: `scenarios-promotion-flawed-${stamp}`, version: '1.0' };
    syncAdvisory({
      id: `SCENARIOS-PROMOTION-${stamp}`,
      modified: new Date().toISOString(),
      summary: `A flaw in ${flawed.name} that no release has fixed yet.`,
      affected: [
        {
          package: { ecosystem: 'Debian:12', name: flawed.name },
          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
        },
      ],
    });
    const amd64 = `${REGISTRY}/${STAGING}:amd64-${stamp}`;
    const arm64 = `${REGISTRY}/${STAGING}:arm64-${stamp}`;
    built(amd64, 'linux/amd64');
    built(arm64, 'linux/arm64', flawed);
    docker(['push', '--quiet', amd64]);
    docker(['push', '--quiet', arm64]);
    const multi = `multi-flawed-${stamp}`;
    docker([
      'buildx',
      'imagetools',
      'create',
      '--tag',
      `${REGISTRY}/${STAGING}:${multi}`,
      amd64,
      arm64,
    ]);
    const digest = await digestOf(page, STAGING, multi);
    const tag = `flawed-${stamp}`;

    await whileCriticalIsRefused(page, async () => {
      await untilWorkHasCaughtUp();
      await page.goto(`/supply/artefacts/${digest}`);
      await page.getByRole('button', { name: `Promote into ${RELEASE}` }).click();
      const dialog = page.getByRole('dialog', { name: `Promote from ${STAGING} into ${RELEASE}?` });
      await dialog.getByLabel(`Tag in ${RELEASE}`).fill(tag);
      const answered = page.waitForResponse((response) =>
        response.url().endsWith('/api/promotions'),
      );
      await dialog.getByRole('button', { name: 'Promote', exact: true }).click();
      const refusal = await answered;

      expect(refusal.status()).toBe(403);
      expect(((await refusal.json()) as { image?: { platform?: string } }).image?.platform).toBe(
        'linux/arm64',
      );
      await expect(dialog.getByRole('alert')).toContainText(
        'Policy refuses this artefact for the target repository.',
      );
      await expect(dialog.getByRole('alert')).toContainText('It concerns its linux/arm64 image.');
      await expectAccessible(page, 'Artefact, a multi-arch promotion refused for one platform');
    });

    expect((await pulledManifest(page.request, OPERATOR, RELEASE, tag)).status).toBe(404);
  });
});
