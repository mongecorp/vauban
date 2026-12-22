import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Page } from '@playwright/test';
import { pulledManifest, pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test, untilWorkHasCaughtUp } from './scenario';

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
const DOCKER = { ...process.env, DOCKER_CONFIG: mkdtempSync(join(tmpdir(), 'scenarios-docker-')) };

function docker(args: string[], input?: string): void {
  execFileSync('docker', args, { input, env: DOCKER, stdio: ['pipe', 'inherit', 'inherit'] });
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

/** Builds `image` for `platform` with Docker's own builder: a Debian 12 root of one clean package. */
function built(image: string, platform = 'linux/amd64'): void {
  const context = mkdtempSync(join(tmpdir(), 'scenarios-promotion-'));
  mkdirSync(join(context, 'etc'));
  mkdirSync(join(context, 'var/lib/dpkg'), { recursive: true });
  writeFileSync(join(context, 'etc/os-release'), 'ID=debian\nVERSION_ID="12"\n');
  writeFileSync(join(context, 'etc/scenarios-marker'), image);
  writeFileSync(
    join(context, 'var/lib/dpkg/status'),
    `Package: ${CLEAN.name}\nStatus: install ok installed\nVersion: ${CLEAN.version}\n`,
  );
  writeFileSync(join(context, 'Dockerfile'), 'FROM scratch\nCOPY etc /etc\nCOPY var /var\n');
  docker(['build', '--quiet', '--platform', platform, '--tag', image, context]);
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
  await dialog.getByRole('button', { name: 'Promote', exact: true }).click();
  await expect(page.getByText(`Promoted into ${RELEASE} as ${tag}.`)).toBeVisible({
    timeout: 30_000,
  });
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
