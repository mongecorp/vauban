import { signInAs, signInAsOperator } from '../principal';
import { expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test('a person asks for an account, an administrator approves it, and the person signs in', async ({
  page,
  browser,
}) => {
  const person = { name: `jordan-${Date.now()}`, password: 'violet tractor mumbles quietly' };
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/supply/settings/principals');
  await page.getByRole('button', { name: 'Open sign-up' }).click();
  await expect(page.getByText('Sign-up is open.')).toBeVisible();

  const visitor = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const asking = await visitor.newPage();
  await asking.goto('/login');
  await asking.getByRole('link', { name: 'Sign up' }).click();
  await expect(asking).toHaveURL(/\/signup$/);
  await expect(asking.getByRole('textbox')).toHaveCount(2);
  await asking.getByRole('textbox', { name: /name/i }).fill(person.name);
  await asking
    .getByLabel(/password/i)
    .first()
    .fill(person.password);
  await expectAccessible(asking, 'Sign up, a request being written');
  await asking.getByRole('button', { name: /sign up|ask|request/i }).click();
  await expect(asking.getByRole('status')).toContainText(/approv/i);
  await expectAccessible(asking, 'Sign up, a request filed');

  await page.reload();
  await page.getByRole('button', { name: `Approve ${person.name}` }).click();
  await expect(page.getByRole('button', { name: `Approve ${person.name}` })).toBeHidden();

  await asking.goto('/login');
  await signInAs(asking, person);
  await expect(asking.getByRole('button', { name: `Signed in as ${person.name}` })).toBeVisible();
  await visitor.close();
});
