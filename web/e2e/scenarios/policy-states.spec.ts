import { Browser, Page } from '@playwright/test';
import { pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  applyDeclaration,
  expect,
  expectAccessible,
  test,
  untilVerdictInputChangesAreJudged,
  whileServeIsStopped,
  whileWorkIsStopped,
} from './scenario';
import { toasts } from '../toasts';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/drafted';
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };
/** A rule refusing what has a high finding, under an id of this run's own. */
const HIGH = (id: string) => `
[[rules]]
id = "${id}"
author = "${OPERATOR}"
modified_at = "2026-12-16T00:00:00Z"

[rules.rule]
kind = "severity_threshold"
minimum = "high"
`;

test.use({ refusals: ['412 PUT /api/policy'] });

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** The policy in force, with the version its next change must name. */
async function inForce(page: Page): Promise<{ etag: string; text: string }> {
  const answer = await page.request.get('/api/policy');
  return {
    etag: answer.headers()['etag'] ?? '',
    text: ((await answer.json()) as { text: string }).text,
  };
}

/** Saves `text` through the API, as another administrator would, and waits until it is judged. */
async function saved(page: Page, text: string): Promise<void> {
  const answer = await page.request.put('/api/policy', {
    headers: {
      ...SAME_ORIGIN,
      'if-match': (await inForce(page)).etag,
      'content-type': 'text/plain',
    },
    data: text,
  });
  expect([200, 204], await answer.text()).toContain(answer.status());
  await untilVerdictInputChangesAreJudged();
}

/** Opens Policies and asks to save the policy in force with `addition`, as a draft. */
async function drafted(page: Page, addition: string) {
  await page.goto('/policies');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Policies');
  const text = page.getByRole('textbox', { name: 'Policy as text' });
  await text.fill((await text.inputValue()) + addition);
  await page.getByRole('button', { name: 'Save…' }).click();
  return page.getByRole('dialog', { name: 'Save this policy?' });
}

/** Holds one artefact in the repository, so a preview has something to judge. */
async function holdingOne(page: Page): Promise<void> {
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};write=${OPERATOR}`);
  await pushedImage(page.request, OPERATOR, REPOSITORY, `drafted-${Date.now()}`, [
    { name: 'scenarios-drafted-lib', version: '1.0' },
  ]);
}

/** A person the operator invited, who joined by the link and is signed in on `page`. */
async function joined(browser: Browser, page: Page): Promise<void> {
  const name = `parker-${Date.now()}`;
  const administrator = await (await browser.newContext()).newPage();
  await signedIn(administrator);
  await administrator.goto('/settings/principals');
  await administrator.getByRole('button', { name: 'Invite a person' }).click();
  await administrator.getByLabel('Name of the person to invite').fill(name);
  await administrator.getByRole('button', { name: 'Invite', exact: true }).click();
  const link = await administrator.getByText(/\/join#/).textContent();
  await administrator.context().close();
  await page.goto(link!.trim());
  await page.getByLabel('Choose a password (required)').fill('violet tractor mumbles quietly');
  await page.getByRole('button', { name: 'Join' }).click();
  await expect(page.getByRole('button', { name: `Signed in as ${name}` })).toBeVisible();
}

test('a policy that cannot be read is said to be unavailable for now', async ({ page }) => {
  await signedIn(page);
  await page.goto('/waivers');
  await whileServeIsStopped(async () => {
    await page
      .getByRole('navigation', { name: 'Vauban' })
      .getByRole('link', { name: 'Policies' })
      .click();
    await expect(
      page.getByText('The policy is unavailable for now. Try again in a moment.'),
    ).toBeVisible();
    await expectAccessible(page, 'Policies, unavailable');
  });
});

test('a person who may not set policy reads it, and is told why it is read-only', async ({
  page,
  browser,
}) => {
  await joined(browser, page);
  await page.goto('/policies');

  await expect(
    page.getByText('Read-only: only the install’s administrator can change the policy.'),
  ).toBeVisible();
  await expectAccessible(page, 'Policies, read-only');
});

test('a policy with no rule says every artefact is served', async ({ page }) => {
  await signedIn(page);
  const kept = await inForce(page);
  await saved(page, 'rules = []\n');
  try {
    await page.goto('/policies');
    await expect(page.getByText('No rule: every artefact is served.')).toBeVisible();
    await expectAccessible(page, 'Policies, no rule');
  } finally {
    await saved(page, kept.text);
  }
});

test('a draft previewed while work is behind says its counts are so far, then that they stalled', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedIn(page);
  await holdingOne(page);
  await untilVerdictInputChangesAreJudged();
  await whileWorkIsStopped(async () => {
    const preview = await drafted(page, HIGH(`stalled-${Date.now()}`));
    await expect(preview).toContainText('So far, this draft would refuse');
    await expect(preview.getByRole('status')).toContainText(
      'Still judging what the repositories hold; the counts refine as it goes.',
    );
    await expectAccessible(page, 'Policies, a preview still judging');

    await expect(preview.getByRole('status')).toContainText('These counts have not moved', {
      timeout: 90_000,
    });
    await expectAccessible(page, 'Policies, a preview stalled');
  });
});

test('a draft previewed in two places stops the first, which says another preview started', async ({
  page,
}) => {
  test.setTimeout(120_000);
  await signedIn(page);
  await holdingOne(page);
  await whileWorkIsStopped(async () => {
    const first = await drafted(page, HIGH(`first-${Date.now()}`));
    await expect(first).toContainText('So far, this draft would refuse');
    const elsewhere = await page.context().newPage();
    await drafted(elsewhere, HIGH(`second-${Date.now()}`));

    await expect(first.getByRole('status')).toContainText(
      'These counts stopped where they are: another preview started.',
    );
    await expectAccessible(page, 'Policies, a preview superseded');
    await elsewhere.close();
  });
});

test('a draft whose preview can no longer be read keeps its counts and says they stopped', async ({
  page,
}) => {
  test.setTimeout(120_000);
  await signedIn(page);
  await holdingOne(page);
  await whileWorkIsStopped(async () => {
    const preview = await drafted(page, HIGH(`stopped-${Date.now()}`));
    await expect(preview).toContainText('So far, this draft would refuse');
    await whileServeIsStopped(async () => {
      await expect(preview.getByRole('status')).toContainText(
        'These counts stopped where they are',
      );
      await expectAccessible(page, 'Policies, a preview stopped');
    });
  });
});

test('a draft disabling a rule for a repository nobody declared names it and may still be saved', async ({
  page,
}) => {
  await signedIn(page);
  const misspelt = `scenarios/draftd-${Date.now()}`;

  const preview = await drafted(
    page,
    HIGH(`undeclared-${Date.now()}`).replace(
      '\n[rules.rule]',
      `disabled_for = ["${misspelt}"]\n\n[rules.rule]`,
    ),
  );

  await expect(preview).toContainText(
    `No repository is declared as ${misspelt}, so disabling rules for it changes nothing yet.`,
  );
  await expect(preview.getByRole('button', { name: 'Save policy' })).toBeEnabled();
  await expectAccessible(page, 'the preview of a draft naming a repository nobody declared');
});

test('a preview taller than the window scrolls, its buttons always in reach', async ({ page }) => {
  await signedIn(page);
  await holdingOne(page);
  await page.setViewportSize({ width: 1280, height: 320 });

  const preview = await drafted(page, HIGH(`tall-${Date.now()}`));

  await expect(preview.getByRole('heading', { name: 'Save this policy?' })).toBeInViewport();
  await expect(preview.getByRole('button', { name: 'Save policy' })).toBeInViewport({ ratio: 1 });
  await expectAccessible(page, 'a preview taller than the window');
  await preview.getByRole('button', { name: 'Cancel' }).click();
  await expect(preview).toBeHidden();
});

test('a repository name longer than the preview is wide wraps inside it', async ({ page }) => {
  await signedIn(page);
  const long = `scenarios/${'nowheretobreak'.repeat(8)}`;

  const preview = await drafted(
    page,
    HIGH(`long-${Date.now()}`).replace(
      '\n[rules.rule]',
      `disabled_for = ["${long}"]\n\n[rules.rule]`,
    ),
  );

  const name = await preview.getByText(long, { exact: true }).boundingBox();
  const dialog = await preview.boundingBox();
  expect(name!.width).toBeLessThan(dialog!.width);
});

test('saving a draft after someone else changed the policy is refused in the dialog', async ({
  page,
}) => {
  test.setTimeout(120_000);
  await signedIn(page);
  const kept = await inForce(page);
  const preview = await drafted(page, HIGH(`late-${Date.now()}`));
  await expect(preview).toContainText(/This draft would refuse \d+ of the \d+ artefacts held/);
  await saved(page, kept.text + HIGH(`meanwhile-${Date.now()}`));
  try {
    await preview.getByRole('button', { name: 'Save policy' }).click();
    await expect(preview.getByRole('alert')).not.toBeEmpty();
    await expectAccessible(page, 'Policies, a save refused');
  } finally {
    await saved(page, kept.text);
  }
});

test('a draft that only adds a comment says comments are not kept, and that nothing was saved', async ({
  page,
}) => {
  await signedIn(page);
  const { etag } = await inForce(page);
  const version = etag.replaceAll('"', '');
  const preview = await drafted(page, '\n# kept for the audit\n');
  await expect(preview).toContainText(
    'Comments are not kept: a saved policy holds its rules only.',
  );

  await preview.getByRole('button', { name: 'Save policy' }).click();

  await expect(page.getByRole('button', { name: 'Save…' })).toBeFocused();
  await expect(toasts(page)).toHaveText(`Nothing to save: version ${version} stays in force.`);
  expect((await inForce(page)).etag).toBe(etag);
});
