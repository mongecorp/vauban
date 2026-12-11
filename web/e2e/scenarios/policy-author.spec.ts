import { signInAsOperator } from '../principal';
import { expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test('Policies names the administrator who last changed a rule by the name they sign in with', async ({
  page,
}) => {
  const rule = `named-${Date.now()}`;
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Policies' })
    .click();
  const text = page.getByRole('textbox', { name: 'Policy as text' });
  await text.fill(`${await text.inputValue()}
[[rules]]
id = "${rule}"
author = "${OPERATOR}"
modified_at = "2026-12-11T00:00:00Z"

[rules.rule]
kind = "severity_threshold"
minimum = "critical"
`);
  await page.getByRole('button', { name: 'Save…' }).click();
  await page
    .getByRole('dialog', { name: 'Save this policy?' })
    .getByRole('button', { name: 'Save policy' })
    .click();

  const saved = page
    .getByRole('region', { name: /rules in force/i })
    .getByRole('listitem')
    .filter({ hasText: rule });
  await expect(saved).toContainText(`Last changed by ${OPERATOR} on`);
  await expect(text).toHaveValue(new RegExp(`id = "${rule}"\\nauthor = "${OPERATOR}"`));
  await expectAccessible(page, 'Policies, a rule just saved');
});
