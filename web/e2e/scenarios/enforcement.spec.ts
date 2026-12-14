import { pulledManifest, pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test, untilWorkCatchesUp } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/held';
/** The CVE tests/scenarios/advisories gives the scenarios, and the package it affects. */
const CVE = 'CVE-2099-20001';
const VULNERABLE = { name: 'scenarios-policies-lib', version: '2.0' };
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

test('turning enforcement on refuses a pull of an artefact the repository already held', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};write=${OPERATOR};set-policy=${OPERATOR}`);
  const digest = await pushedImage(page.request, OPERATOR, REPOSITORY, `held-${Date.now()}`, [
    VULNERABLE,
  ]);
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
  const inForce = await page.request.get('/api/policy');
  const { text } = (await inForce.json()) as { text: string };
  const saved = await page.request.put('/api/policy', {
    headers: {
      ...SAME_ORIGIN,
      'if-match': inForce.headers()['etag'] ?? '',
      'content-type': 'text/plain',
    },
    data: `${text}
[[rules]]
id = "held-${Date.now()}"
author = "${OPERATOR}"
modified_at = "2026-12-11T00:00:00Z"

[rules.rule]
kind = "severity_threshold"
minimum = "critical"
`,
  });
  expect(saved.status(), await saved.text()).toBe(204);
  await untilWorkCatchesUp();

  await page.goto(`/supply/repositories/${REPOSITORY}`);
  await page.getByRole('button', { name: 'Enforce policy…' }).click();
  const enforcement = page.getByRole('dialog', { name: `Enforce policy on ${REPOSITORY}?` });
  await expect(enforcement).toContainText(
    new RegExp(`would refuse [1-9]\\d* of the \\d+ artefacts ${REPOSITORY} holds`),
  );
  await enforcement.getByRole('button', { name: 'Enforce policy' }).click();
  await expect(page.getByRole('button', { name: 'Stop enforcing…' })).toBeVisible();

  await expect
    .poll(async () => (await pulledManifest(page.request, OPERATOR, REPOSITORY, digest)).status, {
      timeout: 60_000,
    })
    .toBe(403);
  await expectAccessible(page, 'a repository enforcing policy');

  await page.getByRole('button', { name: 'Stop enforcing…' }).click();
  await page
    .getByRole('dialog', { name: `Stop enforcing policy on ${REPOSITORY}?` })
    .getByRole('button', { name: 'Stop enforcing' })
    .click();
  await expect(page.getByRole('button', { name: 'Enforce policy…' })).toBeVisible();
});
