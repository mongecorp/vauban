import { Locator, Page } from '@playwright/test';
import { pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  applyDeclaration,
  expect,
  letFiveMinutesPass,
  signUpLeft,
  test,
  untilWorkHasCaughtUp,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository name with no place to break, as long as a segment may be. */
const LONG = `scenarios/dialogs-averylongsegmentwithnowheretobreak`;
const RELEASE = `scenarios/dialogs-release-withnowheretobreakatall`;
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

test.use({ refusals: ['403 POST /api/invitations', '403 PUT /api/sign-up'] });

test.beforeAll(() => {
  applyDeclaration(
    [
      `${LONG};read=${OPERATOR};write=${OPERATOR};set-policy=${OPERATOR}`,
      `${RELEASE};immutable;read=${OPERATOR};promote=${OPERATOR}`,
    ].join(','),
  );
});

/** A phone's window, and the same with the text at twice its size. */
const SIZES = [
  { at: '320 × 568', isTextDoubled: false },
  { at: '320 × 568, with the text at 200 %', isTextDoubled: true },
] as const;

async function signedIn(page: Page, isTextDoubled: boolean): Promise<void> {
  await page.setViewportSize({ width: 320, height: 568 });
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  if (isTextDoubled) {
    await page.addInitScript(() => {
      document.addEventListener('DOMContentLoaded', () => {
        document.documentElement.style.fontSize = '200%';
      });
    });
  }
}

/** Asserts `dialog` lies within the window, scrolls nothing sideways, and shows each of its buttons whole within it. */
async function fitsTheWindow(page: Page, dialog: Locator): Promise<void> {
  await expect(dialog).toBeVisible();
  const { width, height } = page.viewportSize()!;
  const shown = (await dialog.boundingBox())!;
  expect([
    shown.x >= 0,
    shown.y >= 0,
    shown.x + shown.width <= width,
    shown.y + shown.height <= height + 1,
  ]).toEqual([true, true, true, true]);
  expect(await dialog.evaluate((box) => box.scrollWidth <= box.clientWidth)).toBe(true);
  for (const button of await dialog.getByRole('button').all()) {
    const at = (await button.boundingBox())!;
    expect([
      at.x >= shown.x - 1,
      at.y >= 0,
      at.y + at.height <= height + 1,
      at.x + at.width <= shown.x + shown.width + 1,
    ]).toEqual([true, true, true, true]);
  }
}

for (const { at, isTextDoubled } of SIZES) {
  test(`asking before a token is revoked fits the window, ${at}`, async ({ page }) => {
    await signedIn(page, isTextDoubled);
    const name = `a-token-whose-name-runs-on-${Date.now()}`;
    const created = await page.request.post('/api/tokens', {
      headers: SAME_ORIGIN,
      data: { name, expiresInDays: 1 },
    });
    expect(created.status()).toBe(201);
    await page.goto('/supply/settings/tokens');
    await page.getByRole('button', { name: `Revoke ${name}…` }).click();

    await fitsTheWindow(page, page.getByRole('dialog', { name: `Revoke the token ${name}?` }));
  });

  test(`asking for proof fits the window, ${at}`, async ({ page }) => {
    await signedIn(page, isTextDoubled);
    await signUpLeft(page, 'closed');
    letFiveMinutesPass(OPERATOR);
    await page.getByLabel('Name of the person to invite').fill(`invitee-${Date.now()}`);
    await page.getByRole('button', { name: 'Invite', exact: true }).click();

    await fitsTheWindow(page, page.getByRole('dialog', { name: 'Prove it is you' }));
  });

  test(`turning enforcement on, then off, fits the window, ${at}`, async ({ page }) => {
    await signedIn(page, isTextDoubled);
    await page.goto(`/supply/repositories/${LONG}`);
    await page.getByRole('button', { name: 'Enforce policy…' }).click();
    const enforcing = page.getByRole('dialog', { name: `Enforce policy on ${LONG}?` });
    await fitsTheWindow(page, enforcing);
    await enforcing.getByRole('button', { name: 'Enforce policy' }).click();

    await page.getByRole('button', { name: 'Stop enforcing…' }).click();
    const stopping = page.getByRole('dialog', { name: `Stop enforcing policy on ${LONG}?` });
    await fitsTheWindow(page, stopping);
    await stopping.getByRole('button', { name: /^Stop enforcing/ }).click();
  });

  test(`promoting an image fits the window, ${at}`, async ({ page }) => {
    test.setTimeout(120_000);
    await signedIn(page, isTextDoubled);
    const digest = await pushedImage(page.request, OPERATOR, LONG, `fits-${Date.now()}`, []);
    await untilWorkHasCaughtUp();
    await page.goto(`/supply/artefacts/${digest}`);
    await page.getByRole('button', { name: `Promote into ${RELEASE}` }).click();

    await fitsTheWindow(
      page,
      page.getByRole('dialog', { name: `Promote from ${LONG} into ${RELEASE}?` }),
    );
  });
}
