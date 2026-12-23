import { APIRequestContext, Page } from '@playwright/test';
import {
  SCENARIO_BUILD,
  SCENARIO_SIGNER,
  attachedProvenance,
  pushedImage,
  pushedSigned,
} from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test } from './scenario';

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

/** Opens the artefact's Provenance tab until `seen` is in it, as work catches up with the push. */
async function provenanceShown(page: Page, digest: string, seen: string): Promise<void> {
  await expect
    .poll(
      async () => {
        await page.goto(`/supply/artefacts/${digest}`);
        await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
        const provenance = page.getByRole('tab', { name: 'Provenance' });
        if (!(await provenance.isVisible())) return '';
        await provenance.click();
        await expect(provenance).toHaveAttribute('aria-selected', 'true');
        return page.getByRole('tabpanel').innerText();
      },
      { timeout: 60_000 },
    )
    .toContain(seen);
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

test('an image pushed with no provenance says none is attached to its digest', async ({ page }) => {
  const digest = await pushedImage(page.request, OPERATOR, ATTESTED, 'unattested', []);

  await provenanceShown(page, digest, 'No provenance attestation is attached to this digest.');
  await expectAccessible(page, 'Artefact, no provenance attached');
});

test('an image whose provenance verifies says who built it, from what, and who signed it', async ({
  page,
}) => {
  const digest = await pushedSigned(page.request, OPERATOR, ATTESTED, 'attested-shown', 'signed');
  await attachedProvenance(page.request, OPERATOR, ATTESTED, 'signed', 'provenance');

  await provenanceShown(
    page,
    digest,
    `Its attestation verifies, signed by ${SCENARIO_SIGNER.identity}, identity issued by ${SCENARIO_SIGNER.issuer}.`,
  );
  const provenance = page.getByRole('tabpanel');
  await expect(provenance.getByText(SCENARIO_BUILD.builder, { exact: true }).first()).toBeVisible();
  await expect(provenance.getByText(SCENARIO_BUILD.source, { exact: true }).first()).toBeVisible();
  await expectAccessible(page, 'Artefact, provenance that verifies');
});

test('a provenance changed after it was signed says it is not verified, and why', async ({
  page,
}) => {
  const digest = await pushedSigned(page.request, OPERATOR, ATTESTED, 'altered-shown', 'signed');
  await attachedProvenance(page.request, OPERATOR, ATTESTED, 'signed', 'altered-provenance');

  await provenanceShown(page, digest, 'https://ci.elsewhere.example/builder');
  await expect(page.getByRole('tabpanel')).toContainText(
    /Not verified: .+ What it states is kept as stated until it verifies\./,
  );
  await expectAccessible(page, 'Artefact, provenance not verified');
});
