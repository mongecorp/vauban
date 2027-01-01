import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';
import { toasts } from '../toasts';

const PASSWORD = process.env['VAUBAN_BOOTSTRAP_PASSWORD'] ?? '';

test('an administrator invites a person, copies the link once, and withdraws the invitation', async ({
  page,
}) => {
  const name = `invitee-${Date.now()}`;
  await page.goto('/settings/principals');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Principals');

  await page.getByRole('button', { name: 'Invite a person' }).click();
  await page.getByLabel('Name of the person to invite').fill(name);
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  const issued = page.getByText(`The link for ${name} — shown once, here, now`);
  const proof = page.getByRole('dialog', { name: 'Prove it is you' });
  await expect(issued.or(proof)).toBeVisible();
  if (await proof.isVisible()) {
    await proof.getByLabel('Your password (required)').fill(PASSWORD);
    await proof.getByRole('button', { name: 'Confirm' }).click();
  }

  await expect(issued).toBeVisible();
  await expect(page.getByText(/http:\/\/localhost:4200\/join#/)).toBeVisible();
  await page.mouse.move(0, 0);
  expect(await accessibilityViolations(page), 'AXE violations on Principals').toEqual([]);
  await page.getByRole('tab', { name: /^Invitations/ }).click();
  await page.getByRole('button', { name: `Withdraw the invitation for ${name}…` }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Withdraw' }).click();
  await expect(
    toasts(page).filter({ hasText: `${name}’s invitation is withdrawn.` }),
  ).toBeVisible();
  await expect(
    page.getByRole('button', { name: `Withdraw the invitation for ${name}…` }),
  ).toBeHidden();
});

test('a person invited joins by the link, choosing a password, and is signed in', async ({
  page,
  browser,
}) => {
  const name = `joiner-${Date.now()}`;
  await page.goto('/settings/principals');
  await page.getByRole('button', { name: 'Invite a person' }).click();
  await page.getByLabel('Name of the person to invite').fill(name);
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  const issued = page.getByText(`The link for ${name} — shown once, here, now`);
  const proof = page.getByRole('dialog', { name: 'Prove it is you' });
  await expect(issued.or(proof)).toBeVisible();
  if (await proof.isVisible()) {
    await proof.getByLabel('Your password (required)').fill(PASSWORD);
    await proof.getByRole('button', { name: 'Confirm' }).click();
  }
  const link = await page.getByText(/http:\/\/localhost:4200\/join#/).textContent();

  const invitee = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const joining = await invitee.newPage();
  await joining.goto(link!.trim());
  await expect(joining.getByRole('heading', { level: 1 })).toHaveText('Join Vauban');
  await joining.getByLabel('Choose a password (required)').fill('violet tractor mumbles quietly');
  await joining.getByRole('button', { name: 'Join' }).click();

  await expect(joining).toHaveURL(/\/$/);
  await expect(joining.getByRole('button', { name: `Signed in as ${name}` })).toBeVisible();
  await invitee.close();
});

test('leaving while an invitation link is on screen asks first, and staying keeps it', async ({
  page,
}) => {
  const name = `kept-${Date.now()}`;
  await page.goto('/settings/principals');
  await page.getByRole('button', { name: 'Invite a person' }).click();
  await page.getByLabel('Name of the person to invite').fill(name);
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  const issued = page.getByText(`The link for ${name} — shown once, here, now`);
  const proof = page.getByRole('dialog', { name: 'Prove it is you' });
  await expect(issued.or(proof)).toBeVisible();
  if (await proof.isVisible()) {
    await proof.getByLabel('Your password (required)').fill(PASSWORD);
    await proof.getByRole('button', { name: 'Confirm' }).click();
  }
  await expect(
    page.getByText('Leaving this page loses it, and the page asks before you leave.'),
  ).toBeVisible();

  const asked: string[] = [];
  page.once('dialog', (dialog) => {
    asked.push(dialog.message());
    void dialog.dismiss();
  });
  await page
    .getByRole('navigation', { name: 'Vauban' })
    .getByRole('link', { name: 'Overview' })
    .click();

  await expect
    .poll(() => asked)
    .toEqual([`Leave? The invitation link for ${name} is shown only here, and leaving loses it.`]);
  await expect(page).toHaveURL(/\/settings\/principals$/);
  await expect(issued).toBeVisible();
});

test('a person handed a reset link sets a new password and is signed out everywhere else', async ({
  page,
  browser,
}) => {
  const name = `a-reset-${Date.now()}`;
  const confirmedIfAsked = async (shown: ReturnType<typeof page.getByText>) => {
    const proof = page.getByRole('dialog', { name: 'Prove it is you' });
    await expect(shown.or(proof)).toBeVisible();
    if (await proof.isVisible()) {
      await proof.getByLabel('Your password (required)').fill(PASSWORD);
      await proof.getByRole('button', { name: 'Confirm' }).click();
    }
  };
  await page.goto('/settings/principals');
  await page.getByRole('button', { name: 'Invite a person' }).click();
  await page.getByLabel('Name of the person to invite').fill(name);
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  await confirmedIfAsked(page.getByText(`The link for ${name} — shown once, here, now`));
  const invitation = await page.getByText(/http:\/\/localhost:4200\/join#/).textContent();
  const person = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const signedIn = await person.newPage();
  await signedIn.goto(invitation!.trim());
  await signedIn.getByLabel('Choose a password (required)').fill('violet tractor mumbles quietly');
  await signedIn.getByRole('button', { name: 'Join' }).click();
  await expect(signedIn).toHaveURL(/\/$/);

  await page.goto('/settings/principals');
  await page.getByRole('button', { name: `Issue a password reset link for ${name}` }).click();
  await confirmedIfAsked(page.getByText(`The reset link for ${name} — shown once, here, now`));
  const link = await page.getByText(/http:\/\/localhost:4200\/reset#/).textContent();
  await page.mouse.move(0, 0);
  expect(await accessibilityViolations(page), 'AXE violations on Principals').toEqual([]);

  const resetting = await (
    await browser.newContext({ storageState: { cookies: [], origins: [] } })
  ).newPage();
  await resetting.goto(link!.trim());
  await expect(resetting.getByRole('heading', { level: 1 })).toHaveText('Choose a new password');
  await resetting.getByLabel('New password (required)').fill('amber lantern hums softly tonight');
  await resetting.getByRole('button', { name: 'Set the new password' }).click();
  await expect(resetting.getByRole('heading', { level: 1 })).toHaveText('Your password is set');

  await signedIn.reload();
  await expect(signedIn).toHaveURL(/\/login/);
  await person.close();
});
