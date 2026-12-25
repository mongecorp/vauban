import { Page } from '@playwright/test';
import {
  deletedManifest,
  pulledManifest,
  pushedImage,
  pushedImageOfUnknownComposition,
} from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  applyDeclaration,
  expect,
  expectAccessible,
  openedUntilShown,
  syncAdvisory,
  test,
  untilVerdictInputChangesAreJudged,
  whileWorkIsStopped,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository that enforces policy from the moment it is declared. */
const ENFORCED = 'scenarios/refusing';
/** A repository that enforces policy, where the operator may also waive. */
const WAIVABLE = 'scenarios/refusing-waivable';
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };
/** A rule refusing what has a critical finding, which an advisory stating no severity is. */
const CRITICAL = (id: string) => `
[[rules]]
id = "${id}"
author = "${OPERATOR}"
modified_at = "2026-12-16T00:00:00Z"

[rules.rule]
kind = "severity_threshold"
minimum = "critical"
`;

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(
    `${ENFORCED};read=${OPERATOR};write=${OPERATOR};enforce,${WAIVABLE};read=${OPERATOR};write=${OPERATOR};waive=${OPERATOR};enforce`,
  );
}

async function inForce(page: Page): Promise<{ etag: string; text: string }> {
  const answer = await page.request.get('/api/policy');
  return {
    etag: answer.headers()['etag'] ?? '',
    text: ((await answer.json()) as { text: string }).text,
  };
}

/** Saves `text` as the policy in force through the API, and waits until it is judged. */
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
}

/** The address of the denial a pull of `digest` is refused with, once it is refused. */
async function denialOf(page: Page, digest: string, repository = ENFORCED): Promise<string> {
  let address = '';
  await expect
    .poll(
      async () => {
        const pulled = await pulledManifest(page.request, OPERATOR, repository, digest);
        address = pulled.refusal?.errors[0]?.detail.address ?? '';
        return pulled.status;
      },
      { timeout: 60_000 },
    )
    .toBe(403);
  return new URL(address).pathname;
}

/** A pull refused because the artefact's composition could not be read, and its denial. */
async function refusedForItsComposition(page: Page, repository = ENFORCED): Promise<string> {
  const digest = await pushedImageOfUnknownComposition(
    page.request,
    OPERATOR,
    repository,
    `unread-${Date.now()}`,
  );
  return denialOf(page, digest, repository);
}

/** Runs `act` with the policy in force less its rule asking for a known composition. */
async function whileCompositionIsNotAskedFor(page: Page, act: () => Promise<void>): Promise<void> {
  const { text } = await inForce(page);
  const kept = text
    .split(/(?=\[\[rules\]\])/)
    .filter((rule) => !rule.includes('id = "known-composition"'));
  await saved(
    page,
    kept.some((rule) => rule.startsWith('[[rules]]')) ? kept.join('') : 'rules = []\n',
  );
  try {
    await act();
  } finally {
    await saved(page, text);
    await untilVerdictInputChangesAreJudged();
  }
}

/** Runs `act` while a rule refuses what has a critical finding, then puts the policy back. */
async function whileCriticalIsRefused(page: Page, act: () => Promise<void>): Promise<void> {
  const { text } = await inForce(page);
  await saved(page, text + CRITICAL(`critical-${Date.now()}`));
  try {
    await untilVerdictInputChangesAreJudged();
    await act();
  } finally {
    await saved(page, text);
    await untilVerdictInputChangesAreJudged();
  }
}

/** A pull refused for a finding of an advisory no version fixes, and its denial. */
async function refusedForAFinding(page: Page, repository = ENFORCED): Promise<string> {
  syncAdvisory({
    id: 'SCENARIOS-UNFIXED-2',
    modified: '2026-12-16T00:00:00Z',
    summary: 'A flaw in scenarios-stuck-lib that no release has fixed yet.',
    affected: [
      {
        package: { ecosystem: 'Debian:12', name: 'scenarios-stuck-lib' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
      },
    ],
  });
  const digest = await pushedImage(page.request, OPERATOR, repository, `stuck-${Date.now()}`, [
    { name: 'scenarios-stuck-lib', version: '1.0' },
  ]);
  return denialOf(page, digest, repository);
}

test('a refusal because the composition could not be read says so', async ({ page }) => {
  test.setTimeout(120_000);
  await signedIn(page);
  await page.goto(await refusedForItsComposition(page));

  await expect(page.getByText('Its composition could not be read in full.')).toBeVisible();
  await expectAccessible(page, 'Denial, composition unread');
});

test('a refusal no waiver can clear leads only to rebuilding or a policy change', async ({
  page,
}) => {
  test.setTimeout(120_000);
  await signedIn(page);
  await page.goto(await refusedForItsComposition(page));

  await expect(
    page.getByText(`Or whoever may set the policy of ${ENFORCED} can change it.`),
  ).toBeVisible();
  await expect(page.locator('details')).toHaveCount(0);
});

test('a refusal whose finding no version fixes says none is known yet', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  await whileCriticalIsRefused(page, async () => {
    await page.goto(await refusedForAFinding(page));
    await expect(
      page.getByText(/No fixed version of .*scenarios-stuck-lib.* is known yet\./),
    ).toBeVisible();
    await expectAccessible(page, 'Denial, no fix known');
  });
});

test('a refusal the policy no longer makes says it is superseded, and what the artefact is now', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedIn(page);
  const denial = await refusedForItsComposition(page);
  await whileCompositionIsNotAskedFor(page, async () => {
    await untilVerdictInputChangesAreJudged();
    await openedUntilShown(
      page,
      denial,
      (opened) => opened.getByRole('main'),
      /Superseded: against advisory set \d+ the artefact is now/,
    );
    await expectAccessible(page, 'Denial, superseded');
  });
});

/** Runs `act` with the policy just changed and `work` stopped, so that no verdict is kept under it. */
async function whileNothingIsJudgedAgain(page: Page, act: () => Promise<void>): Promise<void> {
  const { text } = await inForce(page);
  await whileWorkIsStopped(async () => {
    await saved(page, text + CRITICAL(`moved-${Date.now()}`));
    await act();
  });
  await saved(page, text);
  await untilVerdictInputChangesAreJudged();
}

test('a refusal says that it still stands though nothing was judged again since the policy changed', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedIn(page);
  const denial = await refusedForItsComposition(page);
  await whileNothingIsJudgedAgain(page, async () => {
    await page.goto(denial);
    await expect(page.getByText('This refusal still stands.')).toBeVisible();
  });
});

test('a refusal whose artefact is no longer held says that it holds no verdict now', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedIn(page);
  const digest = await pushedImageOfUnknownComposition(
    page.request,
    OPERATOR,
    ENFORCED,
    `deleted-${Date.now()}`,
  );
  const denial = await denialOf(page, digest);
  await deletedManifest(page.request, OPERATOR, ENFORCED, digest);
  await whileNothingIsJudgedAgain(page, async () => {
    await page.goto(denial);
    await expect(page.getByText('No verdict is held for this artefact now.')).toBeVisible();
    await expectAccessible(page, 'Denial, no verdict now');
  });
});

test('a person who may not waive a finding is told who may', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  await whileCriticalIsRefused(page, async () => {
    await page.goto(await refusedForAFinding(page));
    await expect(
      page.getByText(`A waiver can be granted by anyone who may waive in ${ENFORCED}.`),
    ).toBeVisible();
    await expectAccessible(page, 'Denial, may not waive');
  });
});

test('an expiry past the latest day is refused at Review, by its field, in the denial’s form', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedIn(page);
  await whileCriticalIsRefused(page, async () => {
    await page.goto(await refusedForAFinding(page, WAIVABLE));
    await page
      .getByLabel('Justification (required)')
      .fill('Accepted until the upstream fix ships.');
    const expiry = page.getByLabel('Expires on (required)');
    await expect(expiry).toHaveAccessibleDescription(/, \d{4}-\d{2}-\d{2} at the latest\./);
    await expiry.fill('2099-01-01');
    await page.getByRole('button', { name: 'Review' }).click();
    await expect(expiry).toBeFocused();
    await expect(expiry).toHaveAttribute('aria-invalid', 'true');
    await expect(expiry).toHaveAccessibleDescription(/Choose \d{4}-\d{2}-\d{2} or earlier\./);
    await expect(page.getByRole('button', { name: 'Grant waiver' })).toBeHidden();
    await expectAccessible(page, 'Denial, an expiry refused');
  });
});
