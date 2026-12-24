import { Page } from '@playwright/test';
import { pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/asked';

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};write=${OPERATOR}`);
}

/** The verdict a pull of `reference` from the repository would meet, as the API answers it. */
async function verdictOf(page: Page, reference: string) {
  const answer = await page.request.get(
    `/api/verdict?repository=${encodeURIComponent(REPOSITORY)}&reference=${encodeURIComponent(reference)}`,
  );
  return { status: answer.status(), body: (await answer.json()) as Record<string, unknown> };
}

test('a pull by tag and a pull by its digest meet the same verdict', async ({ page }) => {
  await signedIn(page);
  const tag = `asked-${Date.now()}`;
  const digest = await pushedImage(page.request, OPERATOR, REPOSITORY, tag, [
    { name: 'scenarios-asked-lib', version: '1.0' },
  ]);

  await expect
    .poll(async () => (await verdictOf(page, digest)).body['verdict'], { timeout: 60_000 })
    .toMatch(/^(compliant|non-compliant)$/);

  const byTag = await verdictOf(page, tag);
  const byDigest = await verdictOf(page, digest);

  expect(byTag.status).toBe(200);
  expect(byDigest).toEqual(byTag);
});

test('a reference the repository does not hold is answered as no artefact known', async ({
  page,
}) => {
  await signedIn(page);

  const unknown = await verdictOf(page, 'never-pushed');

  expect(unknown.status).toBe(404);
  expect(unknown.body['type']).toBe('urn:vauban:problem:artefact-unknown');
});
