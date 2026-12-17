import { Browser, Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import {
  expect,
  expectAccessible,
  letTheThrottleForget,
  signUpLeft,
  test,
  whileServeIsStopped,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };
/** How many requests one address may file in a day. */
const ALLOWANCE = 3;

test.use({ refusals: ['502 POST /api/sign-up-requests', '429 POST /api/sign-up-requests'] });

/** Runs `act` with sign-up open, as an administrator in a browser of their own opens it. */
async function whileSignUpIsOpen(browser: Browser, act: () => Promise<void>): Promise<void> {
  const administrator = await (await browser.newContext()).newPage();
  await administrator.goto('/login');
  await signInAsOperator(administrator);
  await expect(
    administrator.getByRole('button', { name: `Signed in as ${OPERATOR}` }),
  ).toBeVisible();
  await signUpLeft(administrator, 'open');
  try {
    await act();
  } finally {
    await signUpLeft(administrator, 'closed');
    await administrator.context().close();
  }
}

/** A request for an account written on the sign-up screen, not yet sent. */
async function requestWritten(page: Page, name: string): Promise<void> {
  await page.goto('/signup');
  await page.getByRole('textbox', { name: /name/i }).fill(name);
  await page
    .getByLabel(/password/i)
    .first()
    .fill('copper kettle sings at dawn');
}

/** Files `count` requests through the API, from the address the page's requests come from. */
async function requestsFiled(page: Page, count: number): Promise<void> {
  for (const index of Array.from({ length: count }, (_, at) => at)) {
    const filed = await page.request.post('/api/sign-up-requests', {
      headers: SAME_ORIGIN,
      data: { name: `drew-${index}-${Date.now()}`, password: 'copper kettle sings at dawn' },
    });
    expect(filed.status(), await filed.text()).toBeLessThan(300);
  }
}

test('asking for an account while the server cannot answer says to try again', async ({
  page,
  browser,
}) => {
  await whileSignUpIsOpen(browser, async () => {
    await requestWritten(page, `casey-${Date.now()}`);
    await whileServeIsStopped(async () => {
      await page.getByRole('button', { name: 'Ask for an account' }).click();
      await expect(page.getByRole('alert')).toHaveText(
        'Signing up is unavailable for now. Try again in a moment.',
      );
      await expectAccessible(page, 'Sign up, the server unavailable');
    });
  });
});

test('a request beyond the day’s allowance from one address is refused until tomorrow', async ({
  page,
  browser,
}) => {
  letTheThrottleForget();
  await whileSignUpIsOpen(browser, async () => {
    try {
      await requestsFiled(page, ALLOWANCE);
      await requestWritten(page, `drew-${Date.now()}`);
      await page.getByRole('button', { name: 'Ask for an account' }).click();

      await expect(page.getByRole('alert')).toHaveText(
        'Too many requests from here. Try again tomorrow.',
      );
      await expectAccessible(page, 'Sign up, too many requests');
    } finally {
      letTheThrottleForget();
    }
  });
});
