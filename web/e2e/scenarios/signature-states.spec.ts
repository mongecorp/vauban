import { APIRequestContext } from '@playwright/test';
import { SCENARIO_SIGNER, pushedSigned } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const SIGNED = 'scenarios/signed';
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

test.beforeEach(async ({ page }) => {
  applyDeclaration(`${SIGNED};read=${OPERATOR};write=${OPERATOR};set-policy=${OPERATOR}`);
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  const trust = await page.request.get(`/api/repository-trust/${SIGNED}`);
  expect(trust.status(), await trust.text()).toBe(200);
  const { version } = (await trust.json()) as { version: number };
  const declared = await page.request.put(`/api/repository-trust/${SIGNED}`, {
    headers: { ...SAME_ORIGIN, 'if-match': `"${version}"` },
    data: { signers: [SCENARIO_SIGNER], keys: [] },
  });
  expect([200, 204], await declared.text()).toContain(declared.status());
});

/** How the signature of the artefact `digest` stands in the signed repository, once it is told. */
async function signatureStanding(
  request: APIRequestContext,
  digest: string,
): Promise<string | undefined> {
  const verdicts = await request.get(`/api/artefacts/${digest}/verdicts`);
  if (verdicts.status() !== 200) return undefined;
  const body = (await verdicts.json()) as {
    verdicts?: { repository: string; signature?: { standing: string } }[];
  };
  return body.verdicts?.find((verdict) => verdict.repository === SIGNED)?.signature?.standing;
}

test('an image signed by the signer its repository trusts is told so over the API', async ({
  page,
}) => {
  const digest = await pushedSigned(page.request, OPERATOR, SIGNED, 'trusted', 'signed');

  await expect
    .poll(() => signatureStanding(page.request, digest), { timeout: 60_000 })
    .toBe('trusted');
});

test('an image whose signature no trusted root vouches for is told unsigned', async ({ page }) => {
  const digest = await pushedSigned(
    page.request,
    OPERATOR,
    SIGNED,
    'stranger',
    'signed-by-a-stranger',
  );

  await expect
    .poll(() => signatureStanding(page.request, digest), { timeout: 60_000 })
    .toBe('unsigned');
});
