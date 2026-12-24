import { Page } from '@playwright/test';
import { pulledManifest, pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  announced,
  applyDeclaration,
  expect,
  expectAccessible,
  listenForAnnouncements,
  openedUntilShown,
  test,
  untilVerdictInputChangesAreJudged,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/held';
/** The CVE tests/scenarios/advisories gives the scenarios, and the package it affects. */
const CVE = 'CVE-2099-20001';
const VULNERABLE = { name: 'scenarios-policies-lib', version: '2.0' };
/** The version of the same package that the advisory says fixes it. */
const FIXED = { name: 'scenarios-policies-lib', version: '2.0.1' };
/** A repository that enforces policy from the moment it is declared. */
const REBUILT = 'scenarios/rebuilt';
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

/** The rule refusing what has a critical finding, as the policy's text holds it. */
const CRITICAL_FINDINGS_REFUSED = `[rules.rule]
kind = "severity_threshold"
minimum = "critical"
`;

/** Puts in force, under `id`, a rule refusing what has a critical finding, unless one already is. */
async function refusingCriticalFindings(page: Page, id: string): Promise<void> {
  const inForce = await page.request.get('/api/policy');
  const { text } = (await inForce.json()) as { text: string };
  if (text.includes(CRITICAL_FINDINGS_REFUSED)) {
    return;
  }
  const saved = await page.request.put('/api/policy', {
    headers: {
      ...SAME_ORIGIN,
      'if-match': inForce.headers()['etag'] ?? '',
      'content-type': 'text/plain',
    },
    data: `${text}
[[rules]]
id = "${id}"
author = "${OPERATOR}"
modified_at = "2026-12-11T00:00:00Z"

${CRITICAL_FINDINGS_REFUSED}`,
  });
  expect(saved.status(), await saved.text()).toBe(204);
  await untilVerdictInputChangesAreJudged();
}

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
  await refusingCriticalFindings(page, `held-${Date.now()}`);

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
});

test('turning enforcement on, then off, is said once each, with focus on what switches it back', async ({
  page,
}) => {
  const switched = `scenarios/switched-${Date.now()}`;
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${switched};read=${OPERATOR};set-policy=${OPERATOR}`);
  await page.goto(`/supply/repositories/${switched}`);

  await page.getByRole('button', { name: 'Enforce policy…' }).click();
  await listenForAnnouncements(page);
  await page
    .getByRole('dialog', { name: `Enforce policy on ${switched}?` })
    .getByRole('button', { name: 'Enforce policy' })
    .click();
  await expect(page.getByRole('button', { name: 'Stop enforcing…' })).toBeFocused();
  await expect.poll(() => announced(page)).toBe(`${switched} now enforces policy.`);

  await page.getByRole('button', { name: 'Stop enforcing…' }).click();
  await page
    .getByRole('dialog', { name: `Stop enforcing policy on ${switched}?` })
    .getByRole('button', { name: 'Stop enforcing' })
    .click();
  await expect(page.getByRole('button', { name: 'Enforce policy…' })).toBeFocused();
  await expect
    .poll(() => announced(page))
    .toBe(`${switched} now enforces policy. ${switched} no longer enforces policy.`);
  await expectAccessible(page, 'a repository that no longer enforces policy');
});

/** The artefact's holding in the repository that enforces, as the artefact page lists it. */
function holdingIn(page: Page) {
  return page
    .getByRole('region', { name: /^In \d+ repositor/ })
    .getByRole('listitem')
    .filter({ hasText: REBUILT });
}

test('an image rebuilt on the fixed version is pulled under its new tag, and the refused one stays refused', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${REBUILT};read=${OPERATOR};write=${OPERATOR};enforce`);
  await refusingCriticalFindings(page, `rebuilt-${Date.now()}`);
  const at = Date.now();
  const refused = await pushedImage(page.request, OPERATOR, REBUILT, `1.4-${at}`, [VULNERABLE]);
  await openedUntilShown(page, `/supply/artefacts/${refused}`, holdingIn, 'Non-compliant');

  const pulled = await pulledManifest(page.request, OPERATOR, REBUILT, `1.4-${at}`);
  expect(pulled.status).toBe(403);
  const address = pulled.refusal?.errors[0]?.detail.address;
  expect(address, 'the refusal names its denial').toBeDefined();
  const denial = new URL(address ?? '').pathname;
  await page.goto(denial);
  await expect(page.getByRole('region', { name: 'What you can do' })).toContainText(
    `to ${FIXED.version}`,
  );

  const rebuilt = await pushedImage(page.request, OPERATOR, REBUILT, `1.5-${at}`, [FIXED]);
  await openedUntilShown(page, `/supply/artefacts/${rebuilt}`, holdingIn, /\bCompliant/);
  expect((await pulledManifest(page.request, OPERATOR, REBUILT, `1.5-${at}`)).status).toBe(200);
  expect((await pulledManifest(page.request, OPERATOR, REBUILT, `1.4-${at}`)).status).toBe(403);
});
