import { Browser } from '@playwright/test';
import { signInAsOperator } from '../principal';
import {
  announced,
  applyDeclaration,
  expect,
  expectAccessible,
  letTheThrottleForget,
  listenForAnnouncements,
  signUpLeft,
  test,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };
const APP = 'scenarios/sign-up-app';
const RELEASED = 'scenarios/sign-up-released';

/** Files a request for `name` from a browser of its own, as a person asking for an account does. */
async function requested(browser: Browser, name: string): Promise<void> {
  const visitor = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const filed = await visitor.request.post('/api/sign-up-requests', {
    headers: SAME_ORIGIN,
    data: { name, password: 'copper kettle sings at dawn' },
  });
  expect(filed.status(), await filed.text()).toBeLessThan(300);
  await visitor.close();
}

test('a pending request says what approving gives its name, and approving it says so once', async ({
  page,
  browser,
}) => {
  const declared = `kai-${Date.now()}`;
  const undeclared = `noor-${Date.now()}`;
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await signUpLeft(page, 'open');
  letTheThrottleForget();
  await requested(browser, declared);
  await requested(browser, undeclared);
  applyDeclaration(
    `${APP};read=${OPERATOR}+${declared};write=${OPERATOR}+${declared},` +
      `${RELEASED};read=${OPERATOR}+${declared};write=${OPERATOR}`,
  );

  await page.reload();
  await page.getByRole('tab', { name: /^Sign-up/ }).click();
  const approveDeclared = page.getByRole('button', { name: `Approve ${declared}` });
  await expect(approveDeclared).toHaveAccessibleDescription(
    `Approving gives ${declared} read and write on ${APP} and read on ${RELEASED}.`,
  );
  await expect(page.getByRole('button', { name: `Approve ${undeclared}` })).not.toHaveAttribute(
    'aria-describedby',
  );
  await expectAccessible(page, 'Principals, a pending request the declaration grants');

  await listenForAnnouncements(page);
  await approveDeclared.click();
  await expect(page.getByRole('button', { name: `Approve ${undeclared}` })).toBeFocused();
  await expect
    .poll(() => announced(page))
    .toBe(`${declared} is approved, with what the repositories’ declaration grants them.`);

  await page.getByRole('button', { name: `Approve ${undeclared}` }).click();
  await expect
    .poll(() => announced(page))
    .toBe(
      `${declared} is approved, with what the repositories’ declaration grants them. ` +
        `${undeclared} is approved.`,
    );
  await signUpLeft(page, 'closed');
});
