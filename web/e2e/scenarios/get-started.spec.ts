import { signInAsOperator } from '../principal';
import {
  announced,
  expect,
  expectAccessible,
  letFiveMinutesPass,
  listenForAnnouncements,
  test,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

test.use({ refusals: ['403 POST /api/tokens'] });

test('copying a command to get started is announced', async ({ page }) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/supply/start');
  const copy = page
    .getByRole('main')
    .getByRole('button', { name: /^Copy / })
    .first();
  const copied = `Copied ${((await copy.innerText()) ?? '').replace(/^Copy /, '').trim()}.`;

  await listenForAnnouncements(page);

  await copy.click();

  await expect.poll(() => announced(page)).toContain(copied);
});

test('landing on the overview while Get started is incomplete leaves focus at the top of the page', async ({
  page,
}) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/supply');
  await expect(page).toHaveURL(/\/supply\/start$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Get started');
  await page.waitForLoadState('networkidle');

  await page.keyboard.press('Tab');

  expect(await page.evaluate(() => document.activeElement?.closest('main') === null)).toBe(true);
});

test('signing in while Get started is incomplete names Get started, by focusing its heading', async ({
  page,
}) => {
  await page.goto('/login');

  await signInAsOperator(page);

  await expect(page).toHaveURL(/\/supply\/start$/);
  await expect(page.getByRole('heading', { level: 1, name: 'Get started' })).toBeFocused();
});

test('the progress to get started is said as a count of five, on the page and in the rail', async ({
  page,
}) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();

  await page.goto('/supply/start');

  await expect(page.getByRole('main')).toContainText(/\d of 5/);
  await expect(
    page.getByRole('navigation', { name: 'Supply' }).getByRole('link', { name: /Get started/ }),
  ).toHaveAccessibleName(/Get started.*\d of 5/);
});

test('an operator signed in more than five minutes ago creates a token from Get started, once they prove it is them', async ({
  page,
}) => {
  const name = `laptop-${Date.now()}`;
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/supply/start');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Get started');
  await expectAccessible(page, 'Get started');
  letFiveMinutesPass(OPERATOR);

  await page.getByRole('link', { name: 'Get set up' }).click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Get set up');
  await page.getByLabel('Name (required)').fill(name);
  await page.getByRole('button', { name: 'Create token' }).click();
  const proof = page.getByRole('dialog', { name: 'Prove it is you' });
  await expect(proof).toBeVisible();
  await expectAccessible(page, 'the proof a token asks for');
  await proof
    .getByLabel('Your password (required)')
    .fill(process.env['VAUBAN_BOOTSTRAP_PASSWORD'] ?? '');
  await proof.getByRole('button', { name: 'Confirm' }).click();

  await expect(page.getByText(`${name} — shown once, here, now`)).toBeVisible();
  await expect(page.getByRole('button', { name: `Copy the token ${name}` })).toBeVisible();
  await expectAccessible(page, 'a token just created');
});
