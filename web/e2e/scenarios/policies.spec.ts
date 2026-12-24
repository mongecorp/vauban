import { pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  announced,
  applyDeclaration,
  expect,
  expectAccessible,
  listenForAnnouncements,
  test,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/policies';
/** The CVE tests/scenarios/advisories gives this scenario, and the package it affects. */
const CVE = 'CVE-2099-20001';
const VULNERABLE = { name: 'scenarios-policies-lib', version: '2.0' };

/** A rule refusing what has a critical finding, under an id of this run's own. */
const RULE = `no-critical-${Date.now()}`;
const NO_CRITICAL = `
[[rules]]
id = "${RULE}"
author = "${OPERATOR}"
modified_at = "2026-12-11T00:00:00Z"

[rules.rule]
kind = "severity_threshold"
minimum = "critical"
`;

test('an administrator drafts a rule, sees what it would refuse, adjusts it, saves it under their name and enforces it on a repository', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};write=${OPERATOR};set-policy=${OPERATOR}`);
  const digest = await pushedImage(page.request, OPERATOR, REPOSITORY, `policies-${Date.now()}`, [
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

  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Policies' })
    .click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Policies');
  const text = page.getByRole('textbox', { name: 'Policy as text' });
  const inForce = await text.inputValue();
  await text.fill(inForce + NO_CRITICAL);
  await page.getByRole('button', { name: 'Save…' }).click();

  const preview = page.getByRole('dialog', { name: 'Save this policy?' });
  await expect(preview).toContainText(/This draft would refuse [1-9]\d* of the \d+ artefacts held/);
  await expect(preview.getByRole('region', { name: 'Refused by rule' })).toContainText(/: [1-9]/);
  await expectAccessible(page, 'the preview of a draft');

  await preview.getByRole('button', { name: 'Cancel' }).click();
  await expect(preview).toBeHidden();
  await text.fill(inForce + NO_CRITICAL.replace('"critical"', '"high"'));
  await page.getByRole('button', { name: 'Save…' }).click();
  await expect(preview).toContainText(/This draft would refuse [1-9]\d* of the \d+ artefacts held/);
  await listenForAnnouncements(page);
  await page.evaluate(() => {
    const status = document.querySelector('header [role="status"]')!;
    const seen = window as unknown as { focusedWhenSaid?: string };
    new MutationObserver((_, observer) => {
      seen.focusedWhenSaid = document.activeElement?.textContent?.trim();
      observer.disconnect();
    }).observe(status, { childList: true, subtree: true, characterData: true });
  });
  await preview.getByRole('button', { name: 'Save policy' }).click();

  await expect(preview).toBeHidden();
  await expect(page.getByText(/^Version \d+ in force\.$/)).toBeVisible();
  await expect.poll(() => announced(page)).toMatch(/^Policy saved: version \d+ in force\.$/);
  await expect(page.getByRole('button', { name: 'Save…' })).toBeFocused();
  expect(
    await page.evaluate(() => (window as unknown as { focusedWhenSaid?: string }).focusedWhenSaid),
  ).toBe('Save…');
  await expect(page.getByRole('region', { name: /rules in force/i })).toContainText(
    'minimum: high',
  );
  await expect(page.getByRole('region', { name: /rules in force/i })).toContainText(
    `Last changed by ${OPERATOR} on`,
  );
  await expect(text).toHaveValue(new RegExp(`id = "${RULE}"\nauthor = "${OPERATOR}"\n`));
  await expectAccessible(page, 'Policies, the adjusted rule in force');

  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Repositories' })
    .click();
  await page.getByRole('link', { name: REPOSITORY }).click();
  await page.getByRole('button', { name: 'Enforce policy…' }).click();
  const enforcement = page.getByRole('dialog', { name: `Enforce policy on ${REPOSITORY}?` });
  await expect(enforcement).toContainText(
    new RegExp(`would refuse [1-9]\\d* of the \\d+ artefacts ${REPOSITORY} holds`),
  );
  await expectAccessible(page, 'the enforcement preview');
  await enforcement.getByRole('button', { name: 'Enforce policy' }).click();

  await expect(enforcement).toBeHidden();
  await expect(page.getByRole('definition').filter({ hasText: /^\s*Enforced/ })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Stop enforcing…' })).toBeVisible();
  await expectAccessible(page, 'a repository enforcing policy');
});
