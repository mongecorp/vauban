import { expect, test } from '@playwright/test';
import { pushedImage } from '../fixtures/registry';

/** The CVE tests/e2e/advisories gives the journeys, and the package it is filed against. */
const CVE = 'CVE-2099-10401';
const VULNERABLE = { name: 'journeys-robin-lib', version: '1.3' };

test('an image pushed through the registry is composed and found affected by the seeded advisory', async ({
  page,
}) => {
  test.setTimeout(150_000);
  const digest = await pushedImage(
    page.request,
    process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '',
    'journeys/robin',
    `seeded-${Date.now()}`,
    [VULNERABLE],
  );

  await expect
    .poll(
      async () => {
        const answer = await page.request.get(`/api/advisories/${CVE}/affected`);
        const body = (await answer.json()) as { affected: { artefacts: { digest: string }[] } };
        return body.affected.artefacts.map((artefact) => artefact.digest);
      },
      { timeout: 120_000 },
    )
    .toContain(digest);
});
