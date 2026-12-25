import { Page } from '@playwright/test';
import { pushedChart, pushedImage, pushedImageOfUnknownComposition } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  applyDeclaration,
  expect,
  expectAccessible,
  openedUntilShown,
  syncAdvisory,
  test,
  untilVerdictInputChangesAreJudged,
  whileServeIsStopped,
  whileWorkIsStopped,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const STAGING = 'scenarios/staging';
const RELEASE = 'scenarios/release';
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

test.use({
  refusals: [],
});

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** Opens the artefact until `seen` is on its page, as work catches up with the push. */
async function openedWhenShown(page: Page, digest: string, seen: string | RegExp): Promise<void> {
  await openedUntilShown(
    page,
    `/supply/artefacts/${digest}`,
    (opened) => opened.getByRole('main'),
    seen,
  );
}

/** Opens the artefact's findings once work has matched them. */
async function findingsOf(page: Page, digest: string, seen: string): Promise<void> {
  await expect(async () => {
    await page.goto(`/supply/artefacts/${digest}`);
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    const findings = page.getByRole('tab', { name: /^Findings/ });
    await findings.click();
    await expect(findings).toHaveAttribute('aria-selected', 'true');
    await expect(page.getByRole('tabpanel')).toContainText(seen, { timeout: 3_000 });
  }).toPass({ timeout: 60_000 });
}

/** Runs `act` with the policy in force less its rule asking for a known composition. */
async function whileCompositionIsNotAskedFor(page: Page, act: () => Promise<void>): Promise<void> {
  const inForce = async () => {
    const answer = await page.request.get('/api/policy');
    return {
      etag: answer.headers()['etag'] ?? '',
      text: ((await answer.json()) as { text: string }).text,
    };
  };
  const saved = async (text: string) => {
    const { etag } = await inForce();
    const answer = await page.request.put('/api/policy', {
      headers: { ...SAME_ORIGIN, 'if-match': etag, 'content-type': 'text/plain' },
      data: text,
    });
    expect([200, 204], await answer.text()).toContain(answer.status());
    await untilVerdictInputChangesAreJudged();
  };
  const { text } = await inForce();
  const kept = text
    .split(/(?=\[\[rules\]\])/)
    .filter((rule) => !rule.includes('id = "known-composition"'));
  await saved(kept.some((rule) => rule.startsWith('[[rules]]')) ? kept.join('') : 'rules = []\n');
  try {
    await act();
  } finally {
    await saved(text);
  }
}

test('an artefact whose composition work has not recorded yet says so', async ({ page }) => {
  await signedIn(page);
  applyDeclaration(`${STAGING};read=${OPERATOR};write=${OPERATOR}`);
  await whileWorkIsStopped(async () => {
    const digest = await pushedImage(page.request, OPERATOR, STAGING, `fresh-${Date.now()}`, [
      { name: 'scenarios-fresh-lib', version: '1.0' },
    ]);
    await page.goto(`/supply/artefacts/${digest}`);
    await expect(page.getByText('Composition not recorded yet')).toBeVisible();
    await expectAccessible(page, 'Artefact, composition not recorded yet');
  });
});

test('a chart’s page says Vauban does not read what is inside it, to a screen reader too', async ({
  page,
}) => {
  await signedIn(page);
  applyDeclaration(`${STAGING};read=${OPERATOR};write=${OPERATOR}`);
  const digest = await pushedChart(page.request, OPERATOR, STAGING, `1.0.${Date.now()}`);

  await page.goto(`/supply/artefacts/${digest}`);

  await expect(page.getByRole('list', { name: 'Composition' })).toMatchAriaSnapshot(`
    - list "Composition":
      - listitem: Vauban does not read what is inside this kind of artefact.
  `);
  await expectAccessible(page, 'Artefact, a chart');
});

test('an artefact whose package database could be read only in part says what could not', async ({
  page,
}) => {
  test.setTimeout(120_000);
  await signedIn(page);
  applyDeclaration(`${STAGING};read=${OPERATOR};write=${OPERATOR}`);
  const digest = await pushedImage(page.request, OPERATOR, STAGING, `partial-${Date.now()}`, [
    { name: 'scenarios-partial-lib', version: '1.0' },
    { name: 'Not A Package Name', version: '1.0' },
  ]);

  await openedWhenShown(page, digest, /Composition partial · \d+ components? read/);
  await expect(page.getByText('These records could not be read:')).toBeVisible();
  await expectAccessible(page, 'Artefact, composition partial');
});

test('an artefact of unknown composition, where no rule asks for a known one, is not evaluated', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedIn(page);
  applyDeclaration(`${RELEASE};read=${OPERATOR};write=${OPERATOR};enforce`);
  await whileCompositionIsNotAskedFor(page, async () => {
    const digest = await pushedImageOfUnknownComposition(
      page.request,
      OPERATOR,
      RELEASE,
      `unevaluable-${Date.now()}`,
    );
    await openedWhenShown(page, digest, 'Not evaluated because its composition is unknown');
    await expect(page.getByRole('main')).toContainText('This is not a policy refusal.');
    await expectAccessible(page, 'Artefact, not evaluated');
  });
});

test('an artefact no advisory affects says so, as of its advisory set', async ({ page }) => {
  test.setTimeout(120_000);
  await signedIn(page);
  applyDeclaration(`${STAGING};read=${OPERATOR};write=${OPERATOR}`);
  const digest = await pushedImage(page.request, OPERATOR, STAGING, `untouched-${Date.now()}`, [
    { name: 'scenarios-untouched-lib', version: '1.0' },
  ]);

  await findingsOf(page, digest, 'No known advisory affects it');
  await expectAccessible(page, 'Artefact, no finding');
});

test('a finding no version fixes yet says none is known', async ({ page }) => {
  test.setTimeout(120_000);
  await signedIn(page);
  applyDeclaration(`${STAGING};read=${OPERATOR};write=${OPERATOR}`);
  syncAdvisory({
    id: 'SCENARIOS-UNFIXED-1',
    modified: new Date().toISOString(),
    summary: 'A flaw in scenarios-unfixed-lib that no release has fixed yet.',
    affected: [
      {
        package: { ecosystem: 'Debian:12', name: 'scenarios-unfixed-lib' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
      },
    ],
  });
  const digest = await pushedImage(page.request, OPERATOR, STAGING, `unfixed-${Date.now()}`, [
    { name: 'scenarios-unfixed-lib', version: '1.0' },
  ]);

  await findingsOf(page, digest, 'No fixed version is known yet');
  await expectAccessible(page, 'Artefact, no fix known');
});

test('an artefact held where nothing may be promoted into says so', async ({ page }) => {
  await signedIn(page);
  applyDeclaration(`${STAGING};read=${OPERATOR};write=${OPERATOR}`);
  const digest = await pushedImage(page.request, OPERATOR, STAGING, `kept-${Date.now()}`, [
    { name: 'scenarios-kept-lib', version: '1.0' },
  ]);
  await page.goto(`/supply/artefacts/${digest}`);

  await expect(page.getByText('Nowhere you may promote into.')).toBeVisible();
  await expectAccessible(page, 'Artefact, nowhere to promote');
});

test('an artefact whose only promotion would go into a repository not declared immutable says what a target needs', async ({
  page,
}) => {
  await signedIn(page);
  applyDeclaration(
    `${STAGING};read=${OPERATOR};write=${OPERATOR};promote=${OPERATOR},` +
      `${RELEASE};read=${OPERATOR};promote=${OPERATOR}`,
  );
  const digest = await pushedImage(page.request, OPERATOR, STAGING, `mutable-${Date.now()}`, [
    { name: 'scenarios-kept-lib', version: '1.0' },
  ]);

  await openedWhenShown(
    page,
    digest,
    'Only a repository declared immutable can be promoted into. None of the other repositories you have the right to promote into is declared immutable.',
  );
  await expectAccessible(page, 'Artefact, no repository declared immutable to promote into');
});

test('a promotion that policy would refuse says so, and by which rule', async ({ page }) => {
  test.setTimeout(120_000);
  await signedIn(page);
  applyDeclaration(
    `${STAGING};read=${OPERATOR};write=${OPERATOR},${RELEASE};immutable;read=${OPERATOR};promote=${OPERATOR};enforce`,
  );
  const digest = await pushedImageOfUnknownComposition(
    page.request,
    OPERATOR,
    STAGING,
    `candidate-${Date.now()}`,
  );
  await openedWhenShown(page, digest, /Composition unknown/);
  await page.getByRole('button', { name: new RegExp(`Preview.*${RELEASE}`) }).click();

  await expect(page.getByRole('status').filter({ hasText: 'would be refused' })).toContainText(
    `Promotion into ${RELEASE} would be refused`,
  );
  await expectAccessible(page, 'Artefact, a promotion refused');
});

test('an artefact that cannot be read is said to be unavailable for now', async ({ page }) => {
  await signedIn(page);
  applyDeclaration(`${STAGING};read=${OPERATOR};write=${OPERATOR}`);
  const digest = await pushedImage(page.request, OPERATOR, STAGING, `unread-${Date.now()}`, [
    { name: 'scenarios-unread-lib', version: '1.0' },
  ]);
  await page.goto(`/supply/artefacts/${digest}`);
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: /^Waivers/ })
    .click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Waivers');

  await whileServeIsStopped(async () => {
    await page.goBack();
    await expect(
      page.getByText('The artefact cannot be read for now. Try again in a moment.'),
    ).toBeVisible();
    await expectAccessible(page, 'An artefact, unavailable');
  });
});
