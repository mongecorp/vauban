import { APIRequestContext } from '@playwright/test';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pushedImageOfUnknownComposition, pushedSbomAbout } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/supplied-sbom';
/** Where docker and cosign reach the registry: the edge, as a client does. */
const REGISTRY = new URL(process.env['VAUBAN_REGISTRY_URL'] ?? 'http://localhost:8000').host;
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };
const COSIGN = execFileSync('just', ['image', 'cosign-2']).toString().trim();
/** A package SCENARIOS-SUPPLIED-1 affects, by the source package Debian files it under; it states
 * no severity, so it counts as critical. */
const VULNERABLE =
  'pkg:deb/debian/scenarios-supplied-lib@1.0?distro=debian-12&upstream=scenarios-supplied-lib';
/** The rule refusing what has a critical finding, as the policy's text holds it. */
const CRITICAL_FINDINGS_REFUSED = `[rules.rule]
kind = "severity_threshold"
minimum = "critical"
`;
const UNREAD_COMPOSITION_RULE = 'kind = "composition_quality"\nrefuses_partial = false\n';

/** docker's and cosign's logins and cosign's keys, apart from the machine's own. */
const CLIENT = mkdtempSync(join(tmpdir(), 'scenarios-supplied-sbom-'));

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
  expect([200, 204], await put.text()).toContain(put.status());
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
    data: { name: `supplied-sbom-${Date.now()}`, expiresInDays: 1 },
  });
  expect(minted.status(), await minted.text()).toBe(201);
  const { secret } = (await minted.json()) as { secret: string };
  const auth = Buffer.from(`${OPERATOR}:${secret}`).toString('base64');
  writeFileSync(join(CLIENT, 'config.json'), JSON.stringify({ auths: { [REGISTRY]: { auth } } }));

  const generated = cosign('generate-key-pair', '--output-key-prefix', 'publisher');
  expect(generated.isDone, generated.said).toBe(true);
  const trust = await page.request.get(`/api/repository-trust/${REPOSITORY}`);
  const { version } = (await trust.json()) as { version: number };
  const declared = await page.request.put(`/api/repository-trust/${REPOSITORY}`, {
    headers: { ...SAME_ORIGIN, 'if-match': `"${version}"` },
    data: { signers: [], keys: [readFileSync(join(CLIENT, 'publisher.pub')).toString()] },
  });
  expect([200, 204], await declared.text()).toContain(declared.status());

  found = ((await (await page.request.get('/api/policy')).json()) as { text: string }).text;
  expect(found, 'the composition rule the install starts with').toContain(UNREAD_COMPOSITION_RULE);
  const accepting = found.replace(
    UNREAD_COMPOSITION_RULE,
    `${UNREAD_COMPOSITION_RULE}accepts_signed_supply = true\n`,
  );
  await saved(
    page.request,
    accepting.includes(CRITICAL_FINDINGS_REFUSED)
      ? accepting
      : `${accepting}
[[rules]]
id = "supplied-critical-${Date.now()}"
author = "${OPERATOR}"
modified_at = "2026-12-24T00:00:00Z"

${CRITICAL_FINDINGS_REFUSED}`,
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

test.beforeEach(async ({ page }) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
});

test('an image Vauban could not read, judged on the SBOM its publisher signed with a trusted key, says so on its page and on its denial’s', async ({
  page,
}) => {
  test.setTimeout(240_000);
  const tag = `supplied-${Date.now()}`;
  const image = await pushedImageOfUnknownComposition(page.request, OPERATOR, REPOSITORY, tag);
  const sbom = await pushedSbomAbout(page.request, OPERATOR, REPOSITORY, image, [VULNERABLE]);
  const signed = cosign(
    'sign',
    '--key',
    'publisher.key',
    '--tlog-upload=false',
    '--allow-http-registry',
    '--yes',
    `${REGISTRY}/${REPOSITORY}@${sbom}`,
  );
  expect(signed.isDone, signed.said).toBe(true);

  let refusal = '';
  await expect
    .poll(() => (refusal = pulled(`@${image}`).said), { timeout: 150_000, intervals: [2_000] })
    .toMatch(`Its source states no severity, and ${REPOSITORY}'s policy counts it as critical.`);
  expect(refusal).toContain('refused by policy');

  await page.goto(`/supply/artefacts/${image}`);
  const main = page.getByRole('main');
  await expect(main).toContainText(
    /Vauban could not read its composition; it was supplied as an SBOM, signed with a key, \S+\./,
  );
  await expect(page.getByRole('link', { name: 'See the SBOM' })).toHaveAttribute(
    'href',
    `/supply/artefacts/${sbom}`,
  );
  await expect(main).toContainText(
    `Judged on the supplied SBOM, signed with a key ${REPOSITORY} trusts.`,
  );
  await expectAccessible(page, 'an artefact judged on a supplied SBOM');

  const address = /https?:\/\/\S+\/supply\/denials\/[\w-]+/.exec(refusal)?.[0];
  expect(address, 'the refusal names the page that explains it').toBeDefined();
  await page.goto(new URL(address!).pathname);
  await expect(page.getByRole('main')).toContainText(
    /Composition\s*Supplied as an SBOM, signed with a key, \S+/,
  );
  await expectAccessible(page, 'a denial of an artefact judged on a supplied SBOM');
});
