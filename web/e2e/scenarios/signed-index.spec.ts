import { APIRequestContext } from '@playwright/test';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MultiPlatformImage, pushedMultiPlatformImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/signed-index';
/** Where docker and cosign reach the registry: the edge, as a client does. */
const REGISTRY = new URL(process.env['VAUBAN_REGISTRY_URL'] ?? 'http://localhost:8000').host;
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };
/** The platform docker pulls on this machine, and another that only the index names. */
const HERE = execFileSync('docker', ['version', '-f', '{{.Server.Arch}}']).toString().trim();
const ELSEWHERE = HERE === 'arm64' ? 'amd64' : 'arm64';
const COSIGN = execFileSync('just', ['image', 'cosign-2']).toString().trim();

/** docker's and cosign's logins and cosign's keys, apart from the machine's own. */
const CLIENT = mkdtempSync(join(tmpdir(), 'scenarios-signed-index-'));

/** What a client answered: whether it succeeded, and all it printed. */
interface Answered {
  readonly isDone: boolean;
  readonly said: string;
}

function docker(...args: string[]): Answered {
  const done = spawnSync('docker', args, { env: { ...process.env, DOCKER_CONFIG: CLIENT } });
  return { isDone: done.status === 0, said: `${done.stdout}${done.stderr}` };
}

function cosign(...args: string[]): Answered {
  return docker(
    'run',
    '--rm',
    '--network',
    'host',
    '-u',
    `${process.getuid?.() ?? 0}:${process.getgid?.() ?? 0}`,
    '-e',
    'HOME=/client',
    '-e',
    'DOCKER_CONFIG=/client',
    '-e',
    'COSIGN_PASSWORD=',
    '-v',
    `${CLIENT}:/client`,
    '-w',
    '/client',
    COSIGN,
    ...args,
  );
}

/** Pulls `reference` from the repository with docker, as it has never held it. */
function pulled(reference: string): Answered {
  const image = `${REGISTRY}/${REPOSITORY}${reference}`;
  docker('image', 'rm', '-f', image);
  return docker('pull', image);
}

/** Saves `text` as the policy in force, over the version read. */
async function saved(request: APIRequestContext, text: string): Promise<void> {
  const read = await request.get('/api/policy');
  const put = await request.put('/api/policy', {
    headers: {
      ...SAME_ORIGIN,
      'if-match': read.headers()['etag'] ?? '',
      'content-type': 'text/plain',
    },
    data: text,
  });
  expect(put.status(), await put.text()).toBe(204);
}

/** The policy found in force, put back once the scenarios here are done. */
let found: string | undefined;

test.beforeAll(async ({ browser }) => {
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};write=${OPERATOR};set-policy=${OPERATOR}`);
  const page = await browser.newPage();
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();

  const minted = await page.request.post('/api/tokens', {
    headers: SAME_ORIGIN,
    data: { name: `signed-index-${Date.now()}`, expiresInDays: 1 },
  });
  expect(minted.status(), await minted.text()).toBe(201);
  const { secret } = (await minted.json()) as { secret: string };
  const auth = Buffer.from(`${OPERATOR}:${secret}`).toString('base64');
  writeFileSync(join(CLIENT, 'config.json'), JSON.stringify({ auths: { [REGISTRY]: { auth } } }));

  const generated = cosign('generate-key-pair', '--output-key-prefix', 'release');
  expect(generated.isDone, generated.said).toBe(true);
  const trust = await page.request.get(`/api/repository-trust/${REPOSITORY}`);
  const { version } = (await trust.json()) as { version: number };
  const declared = await page.request.put(`/api/repository-trust/${REPOSITORY}`, {
    headers: { ...SAME_ORIGIN, 'if-match': `"${version}"` },
    data: { signers: [], keys: [readFileSync(join(CLIENT, 'release.pub')).toString()] },
  });
  expect([200, 204], await declared.text()).toContain(declared.status());

  found = ((await (await page.request.get('/api/policy')).json()) as { text: string }).text;
  await saved(
    page.request,
    `${found}
[[rules]]
id = "signed-index-${Date.now()}"
author = "${OPERATOR}"
modified_at = "2026-12-23T00:00:00Z"

[rules.rule]
kind = "signature_required"
`,
  );
  const enforced = await page.request.put(`/api/repository-enforcement/${REPOSITORY}`, {
    headers: SAME_ORIGIN,
  });
  expect(enforced.status(), await enforced.text()).toBeLessThan(300);
  await page.close();
});

test.afterAll(async ({ browser }) => {
  const page = await browser.newPage();
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  if (found !== undefined) await saved(page.request, found);
  await page.close();
});

async function pushed(request: APIRequestContext, tag: string): Promise<MultiPlatformImage> {
  return pushedMultiPlatformImage(request, OPERATOR, REPOSITORY, tag, [HERE, ELSEWHERE]);
}

test.beforeEach(async ({ page }) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
});

test('a multi-platform image whose index cosign signed with a declared key is pulled by docker, by its tag and by one platform’s digest', async ({
  page,
}) => {
  test.setTimeout(180_000);
  const tag = `signed-${Date.now()}`;
  const image = await pushed(page.request, tag);

  const signed = cosign(
    'sign',
    '--key',
    'release.key',
    '--tlog-upload=false',
    '--allow-http-registry',
    '--yes',
    `${REGISTRY}/${REPOSITORY}@${image.index}`,
  );
  expect(signed.isDone, signed.said).toBe(true);

  await expect
    .poll(() => pulled(`:${tag}`).isDone, { timeout: 120_000, intervals: [2_000] })
    .toBe(true);
  const byDigest = pulled(`@${image.images[HERE]}`);
  expect(byDigest.isDone, byDigest.said).toBe(true);
});

test('a multi-platform image whose index nobody signed is refused to docker, and the page says it is unsigned', async ({
  page,
}) => {
  test.setTimeout(180_000);
  const tag = `unsigned-${Date.now()}`;
  await pushed(page.request, tag);

  let refusal = '';
  await expect
    .poll(() => (refusal = pulled(`:${tag}`).said), { timeout: 120_000, intervals: [2_000] })
    .toMatch(/refused by policy: rule `signed-index-\d+`/);
  const address = /https?:\/\/\S+\/supply\/denials\/[\w-]+/.exec(refusal)?.[0];
  expect(address, 'the refusal names the page that explains it').toBeDefined();

  await page.goto(new URL(address!).pathname);
  await expect(page.getByRole('main')).toContainText(
    `It is unsigned. ${REPOSITORY} serves only what a signer it trusts has signed.`,
  );
  await expectAccessible(page, 'a denial of an image whose index nobody signed');
});
