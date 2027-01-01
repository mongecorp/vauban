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

/** Whether the pointer, at the middle of `button`, lands on it rather than on what covers it. */
function isUncovered(button: Element): boolean {
  const { left, top, width, height } = button.getBoundingClientRect();
  const hit = document.elementFromPoint(left + width / 2, top + height / 2);
  return !!hit && button.contains(hit);
}

/**
 * Asserts `dialog` lies within the window and scrolls nothing sideways, and that each of its buttons,
 * once it has focus, is whole within it and uncovered.
 */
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
    await button.focus();
    const at = (await button.boundingBox())!;
    expect([
      at.x >= shown.x - 1,
      at.y >= 0,
      at.y + at.height <= height + 1,
      at.x + at.width <= shown.x + shown.width + 1,
    ]).toEqual([true, true, true, true]);
    expect(await button.evaluate(isUncovered), await button.textContent()).toBe(true);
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
    await page.goto('/settings/tokens');
    await page.getByRole('button', { name: `Revoke ${name}…` }).click();

    await fitsTheWindow(page, page.getByRole('dialog', { name: `Revoke the token ${name}?` }));
  });

  test(`asking for proof fits the window, ${at}`, async ({ page }) => {
    await signedIn(page, isTextDoubled);
    await signUpLeft(page, 'closed');
    letFiveMinutesPass(OPERATOR);
    await page.getByRole('button', { name: 'Invite a person' }).click();
    await page.getByLabel('Name of the person to invite').fill(`invitee-${Date.now()}`);
    await page.getByRole('button', { name: 'Invite', exact: true }).click();

    await fitsTheWindow(page, page.getByRole('dialog', { name: 'Prove it is you' }));
  });

  test(`turning enforcement on, then off, fits the window, ${at}`, async ({ page }) => {
    await signedIn(page, isTextDoubled);
    await page.goto(`/repositories/${LONG}`);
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
    await page.goto(`/artefacts/${digest}`);
    await page.getByRole('button', { name: `Promote into ${RELEASE}` }).click();
    const promoting = page.getByRole('dialog', { name: `Promote from ${LONG} into ${RELEASE}?` });
    await promoting.getByLabel(`Tag in ${RELEASE}`).fill('1.4.2');

    await fitsTheWindow(page, promoting);
  });

  test(`asking before a policy is saved fits the window, ${at}`, async ({ page }) => {
    await signedIn(page, isTextDoubled);
    await page.goto('/policies');
    const text = page.getByRole('textbox', { name: 'Policy as text' });
    await text.fill(
      (await text.inputValue()) +
        `
[[rules]]
id = "fits-${Date.now()}"
author = "${OPERATOR}"
modified_at = "2026-12-16T00:00:00Z"
disabled_for = ["scenarios/dialogs-undeclared-averylongsegmentwithnowheretobreak"]

[rules.rule]
kind = "severity_threshold"
minimum = "high"
`,
    );
    await page.getByRole('button', { name: 'Save…' }).click();
    const saving = page.getByRole('dialog', { name: 'Save this policy?' });
    await expect(saving.getByRole('button', { name: 'Save policy' })).toBeVisible();

    await fitsTheWindow(page, saving);
  });
}
