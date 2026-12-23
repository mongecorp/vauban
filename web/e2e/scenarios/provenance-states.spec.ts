import { APIRequestContext } from '@playwright/test';
import {
  SCENARIO_BUILD,
  SCENARIO_SIGNER,
  attachedProvenance,
  pushedSigned,
} from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const ATTESTED = 'scenarios/attested';

test.beforeEach(async ({ page }) => {
  applyDeclaration(`${ATTESTED};read=${OPERATOR};write=${OPERATOR}`);
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
});

/** The artefact `digest`'s provenance, once it is read; none before. */
async function provenanceOf(
  request: APIRequestContext,
  digest: string,
): Promise<{ attestations: unknown[] } | undefined> {
  const provenance = await request.get(`/api/artefacts/${digest}/provenance`);
  if (provenance.status() !== 200) return undefined;
  const body = (await provenance.json()) as { reading: string; attestations: unknown[] };
  return body.reading === 'read' ? body : undefined;
}

test('an image whose provenance its signer attests is told so over the API', async ({ page }) => {
  const digest = await pushedSigned(page.request, OPERATOR, ATTESTED, 'attested', 'signed');

  await attachedProvenance(page.request, OPERATOR, ATTESTED, 'signed', 'provenance');

  await expect
    .poll(() => provenanceOf(page.request, digest), { timeout: 60_000 })
    .toEqual({
      reading: 'read',
      attestations: expect.arrayContaining([
        expect.objectContaining({
          builder: expect.objectContaining({ name: SCENARIO_BUILD.builder }),
          source: expect.objectContaining({ name: SCENARIO_BUILD.source }),
          verifies: true,
          signedBy: SCENARIO_SIGNER,
        }),
      ]),
    });
});

test('a provenance changed after it was signed is told as not verifying', async ({ page }) => {
  const digest = await pushedSigned(page.request, OPERATOR, ATTESTED, 'altered', 'signed');

  await attachedProvenance(page.request, OPERATOR, ATTESTED, 'signed', 'altered-provenance');

  await expect
    .poll(() => provenanceOf(page.request, digest), { timeout: 60_000 })
    .toEqual({
      reading: 'read',
      attestations: expect.arrayContaining([
        expect.objectContaining({
          builder: expect.objectContaining({ name: 'https://ci.elsewhere.example/builder' }),
          verifies: false,
        }),
      ]),
    });
});

test("a provenance about another image is not counted as this one's", async ({ page }) => {
  const digest = await pushedSigned(
    page.request,
    OPERATOR,
    ATTESTED,
    'attested-elsewhere',
    'signed-by-a-stranger',
  );

  const referrer = await attachedProvenance(
    page.request,
    OPERATOR,
    ATTESTED,
    'signed-by-a-stranger',
    'provenance',
  );
  await expect.poll(() => provenanceOf(page.request, referrer), { timeout: 60_000 }).toBeDefined();

  await expect
    .poll(() => provenanceOf(page.request, digest), { timeout: 60_000 })
    .toEqual({ reading: 'read', attestations: [] });
});
