import { Page } from '@playwright/test';
import { pulledManifest, pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  announced,
  applyDeclaration,
  expect,
  forgetWhatWasGivenUpOn,
  listenForAnnouncements,
  syncAdvisory,
  test,
  untilVerdictInputChangesAreJudged,
  whileADeliveryIsGivenUpOn,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository that enforces policy, where the operator may waive. */
const WAIVABLE = 'scenarios/heard';
/** Where an artefact is promoted from, and the released repository it is promoted into. */
const STAGED = 'scenarios/heard-staged';
const RELEASED = 'scenarios/heard-released';
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

test.use({ refusals: ['401 POST /api/session', '422 POST /api/policy-previews'] });

test.afterEach(forgetWhatWasGivenUpOn);

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** Opens the denial a pull of an artefact with an unfixed finding is refused with. */
async function openedADenial(page: Page): Promise<void> {
  applyDeclaration(`${WAIVABLE};read=${OPERATOR};write=${OPERATOR};waive=${OPERATOR};enforce`);
  syncAdvisory({
    id: 'SCENARIOS-HEARD-1',
    modified: '2026-12-16T00:00:00Z',
    summary: 'A flaw in scenarios-heard-lib that no release has fixed yet.',
    affected: [
      {
        package: { ecosystem: 'Debian:12', name: 'scenarios-heard-lib' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
      },
    ],
  });
  const digest = await pushedImage(page.request, OPERATOR, WAIVABLE, `heard-${Date.now()}`, [
    { name: 'scenarios-heard-lib', version: '1.0' },
  ]);
  let address = '';
  await expect
    .poll(
      async () => {
        const pulled = await pulledManifest(page.request, OPERATOR, WAIVABLE, digest);
        address = pulled.refusal?.errors[0]?.detail.address ?? '';
        return pulled.status;
      },
      { timeout: 60_000 },
    )
    .toBe(403);
  await page.goto(new URL(address).pathname);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Refused by policy');
}

/** Runs `act` while a rule refuses what has a critical finding, then puts the policy back. */
async function whileCriticalIsRefused(page: Page, act: () => Promise<void>): Promise<void> {
  const inForce = await page.request.get('/api/policy');
  const { text } = (await inForce.json()) as { text: string };
  const save = async (policy: string) => {
    const etag = (await page.request.get('/api/policy')).headers()['etag'] ?? '';
    const answer = await page.request.put('/api/policy', {
      headers: { ...SAME_ORIGIN, 'if-match': etag, 'content-type': 'text/plain' },
      data: policy,
    });
    expect(answer.status(), await answer.text()).toBe(204);
    await untilVerdictInputChangesAreJudged();
  };
  await save(`${text}
[[rules]]
id = "heard-${Date.now()}"
author = "${OPERATOR}"
modified_at = "2026-12-16T00:00:00Z"

[rules.rule]
kind = "severity_threshold"
minimum = "critical"
`);
  try {
    await act();
  } finally {
    await save(text);
  }
}

test('a wrong password is announced without moving to it', async ({ page }) => {
  await page.goto('/login');
  await page.getByLabel('Name').fill(OPERATOR);
  await page.getByLabel('Password (required)').fill('not the password');

  await listenForAnnouncements(page);

  await page.getByRole('button', { name: 'Sign in', exact: true }).click();

  await expect(page.getByRole('alert')).toBeVisible();
  const refusal = await page.getByRole('alert').innerText();
  await expect.poll(() => announced(page)).toContain(refusal.trim().replace(/\s+/g, ' '));
});

test('the password reveal says whether the password is shown', async ({ page }) => {
  await page.goto('/login');
  const reveal = page.getByRole('button', { name: 'Show password' });
  await expect(reveal).toHaveAttribute('aria-pressed', 'false');

  await reveal.focus();
  await page.keyboard.press('Space');

  await expect(reveal).toHaveAttribute('aria-pressed', 'true');
});

test('a denial reads its heading first, then its reference', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  await whileCriticalIsRefused(page, async () => {
    await openedADenial(page);

    const headings = await page.getByRole('main').getByRole('heading').allInnerTexts();
    expect(headings[0]).toBe('Refused by policy');
    await expect(page.getByRole('main')).toContainText(/dn_\w+/);
  });
});

test('an empty justification is refused with its field', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  await whileCriticalIsRefused(page, async () => {
    await openedADenial(page);
    const justification = page.getByLabel('Justification (required)');
    await justification.focus();
    await page.getByLabel('Expires on (required)').focus();

    await page.getByRole('button', { name: 'Review' }).click();

    await expect(justification).toHaveAttribute('aria-invalid', 'true');
    await expect(justification).toHaveAccessibleDescription(/required/i);
  });
});

test('a draft policy that cannot be read is refused aloud, and stays as typed', async ({
  page,
}) => {
  await signedIn(page);
  await page.goto('/supply/policies');
  const text = page.getByRole('textbox', { name: 'Policy as text' });
  await expect(text).toHaveValue(/\[\[rules\]\]/);
  await text.fill('rules = 3');

  await listenForAnnouncements(page);

  await page.getByRole('button', { name: 'Save…' }).click();

  await expect(page.getByRole('alert')).toBeVisible();
  const refusal = await page.getByRole('alert').innerText();
  await expect.poll(() => announced(page)).toContain(refusal.trim().replace(/\s+/g, ' '));
  await expect(text).toHaveValue('rules = 3');
});

test('the save dialog takes focus, and gives it back to Save… once cancelled', async ({ page }) => {
  await signedIn(page);
  await page.goto('/supply/policies');
  const text = page.getByRole('textbox', { name: 'Policy as text' });
  await expect(text).toHaveValue(/\[\[rules\]\]/);
  await text.fill(`${await text.inputValue()}\n`);
  const save = page.getByRole('button', { name: 'Save…' });
  await save.click();
  const dialog = page.getByRole('dialog', { name: 'Save this policy?' });
  await expect(dialog).toBeVisible();
  await expect
    .poll(() => dialog.evaluate((open) => open.contains(document.activeElement)))
    .toBe(true);

  await page.keyboard.press('Escape');

  await expect(dialog).toBeHidden();
  await expect(save).toBeFocused();
});

/** An artefact held in a repository it may be promoted from, into a released one, opened. */
async function openedAPromotableArtefact(page: Page): Promise<string> {
  applyDeclaration(
    `${STAGED};read=${OPERATOR};write=${OPERATOR},${RELEASED};immutable;read=${OPERATOR};promote=${OPERATOR}`,
  );
  const digest = await pushedImage(page.request, OPERATOR, STAGED, `heard-${Date.now()}`, [
    { name: 'scenarios-heard-promoted-lib', version: '1.0' },
  ]);
  await page.goto(`/supply/artefacts/${digest}`);
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  return digest;
}

test('an artefact’s verdict is said in words', async ({ page }) => {
  await signedIn(page);

  await openedAPromotableArtefact(page);

  await expect(page.getByRole('main')).toContainText(
    /Compliant|Non-compliant|Not evaluated|Pending/,
  );
});

test('deliveries given up on are said in words, with how to release them', async ({ page }) => {
  await signedIn(page);

  await whileADeliveryIsGivenUpOn(async () => {
    await page.goto('/supply');

    await expect(page.getByRole('list', { name: 'Health' })).toMatchAriaSnapshot(`
      - list "Health":
        - listitem: /Outbox .+ behind; .+ given up on. release .+ README’s steps for VaubanOutboxParked/
    `);
  });
});

test('the promotion dialog takes focus, and gives it back to Promote… once cancelled', async ({
  page,
}) => {
  await signedIn(page);
  await openedAPromotableArtefact(page);
  const promote = page.getByRole('button', { name: `Promote into ${RELEASED}` });
  await promote.click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toBeVisible();
  await expect
    .poll(() => dialog.evaluate((open) => open.contains(document.activeElement)))
    .toBe(true);

  await page.keyboard.press('Escape');

  await expect(dialog).toBeHidden();
  await expect(promote).toBeFocused();
});

test('a granted waiver is announced', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  await whileCriticalIsRefused(page, async () => {
    await openedADenial(page);
    await page
      .getByLabel('Justification (required)')
      .fill('Accepted until the upstream fix ships.');
    const inAMonth = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
    await page.getByLabel('Expires on (required)').fill(inAMonth);
    await page.getByRole('button', { name: 'Review' }).click();

    await listenForAnnouncements(page);

    await page.getByRole('button', { name: 'Grant waiver' }).click();

    await expect(page.getByText('Waiver granted.')).toBeVisible();
    await expect.poll(() => announced(page)).toContain('Waiver granted.');
  });
});

test('focus stays with a waiver once it is granted', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  await whileCriticalIsRefused(page, async () => {
    await openedADenial(page);
    await page
      .getByLabel('Justification (required)')
      .fill('Accepted until the upstream fix ships.');
    const inAMonth = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
    await page.getByLabel('Expires on (required)').fill(inAMonth);
    await page.getByRole('button', { name: 'Review' }).click();

    await page.getByRole('button', { name: 'Grant waiver' }).click();

    await expect(page.getByText('Waiver granted.')).toBeVisible();
    expect(await page.evaluate(() => document.activeElement === document.body)).toBe(false);
  });
});

test('what a promotion preview foresees is announced', async ({ page }) => {
  await signedIn(page);
  await openedAPromotableArtefact(page);
  await listenForAnnouncements(page);

  await page.getByRole('button', { name: `Preview promotion into ${RELEASED}` }).click();

  await expect(page.getByRole('status').filter({ hasText: RELEASED })).toBeVisible();
  await expect
    .poll(() => announced(page))
    .toContain(await page.getByRole('status').filter({ hasText: RELEASED }).innerText());
});
