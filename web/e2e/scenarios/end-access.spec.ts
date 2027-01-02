import { Browser, Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { expect, expectAccessible, test } from './scenario';
import { toasts } from '../toasts';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const PRINCIPALS = '/settings/principals';
const FIRST_PASSWORD = 'violet tractor mumbles quietly';
const NEXT_PASSWORD = 'amber lantern hums softly tonight';

async function administering(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto(PRINCIPALS);
}

/** A person the operator invited, signed in in a browser of their own. */
async function joined(browser: Browser, operator: Page, name: string): Promise<Page> {
  await operator.getByRole('button', { name: 'Invite a person' }).click();
  await operator.getByLabel('Name of the person to invite').fill(name);
  await operator.getByRole('button', { name: 'Invite', exact: true }).click();
  const link = await operator.getByText(/\/join#/).textContent();
  const person = await (await browser.newContext()).newPage();
  await person.goto(link!.trim());
  await person.getByLabel('Choose a password (required)').fill(FIRST_PASSWORD);
  await person.getByRole('button', { name: 'Join' }).click();
  await expect(person.getByRole('button', { name: `Signed in as ${name}` })).toBeVisible();
  return person;
}

async function signIn(person: Page, name: string, password: string): Promise<void> {
  await person.goto('/login');
  await person.getByLabel(/^Name/).fill(name);
  await person.getByLabel(/^Password/).fill(password);
  await person.getByRole('button', { name: 'Sign in', exact: true }).click();
}

test('an administrator ends a person’s access by keyboard, and restores it with a link', async ({
  page,
  browser,
}) => {
  const name = `a-leaver-${Date.now()}`;
  await administering(page);
  const person = await joined(browser, page, name);
  page.on('dialog', (leaving) => void leaving.accept());
  await page.goto(PRINCIPALS);

  await page.getByRole('button', { name: `End access for ${name}…` }).press('Enter');
  const ending = page.getByRole('dialog', { name: `End ${name}’s access?` });
  await expect(ending).toContainText('Their session ends now. They hold no token.');
  await expectAccessible(page, 'Principals, asked before ending access');
  await ending.getByRole('button', { name: 'End access' }).press('Enter');

  await expect(toasts(page)).toHaveText(`${name}’s access has ended.`);
  const restore = page.getByRole('button', { name: `Restore access for ${name}…` });
  await expect(restore).toBeFocused();
  await expectAccessible(page, 'Principals, access ended');
  await person.reload();
  await expect(person).toHaveURL(/\/login/);
  await signIn(person, name, FIRST_PASSWORD);
  await expect(person.getByRole('alert')).not.toBeEmpty();

  await page.getByLabel('Show').selectOption('Access ended');
  await expect(page).toHaveURL(/access=ended/);
  const everyone = page.getByRole('tabpanel', { name: 'Everyone' }).getByRole('row');
  await expect(everyone.filter({ hasText: name })).toBeVisible();
  await expect(page.getByRole('rowheader', { name: OPERATOR, exact: true })).toBeHidden();
  await restore.press('Enter');
  const restoring = page.getByRole('dialog', { name: `Restore ${name}’s access?` });
  await expectAccessible(page, 'Principals, asked before restoring access');
  await restoring.getByRole('button', { name: 'Restore access' }).press('Enter');

  await expect(page.getByRole('button', { name: `Copy the reset link for ${name}` })).toBeFocused();
  await expectAccessible(page, 'Principals, access restored');
  const link = await page.getByText(/\/reset#/).textContent();
  await person.goto(link!.trim());
  await person.getByLabel('New password (required)').fill(NEXT_PASSWORD);
  await person.getByRole('button', { name: 'Set the new password' }).click();
  await expect(person.getByRole('heading', { level: 1 })).toHaveText('Your password is set');
  await signIn(person, name, NEXT_PASSWORD);
  await expect(person.getByRole('button', { name: `Signed in as ${name}` })).toBeVisible();
});
