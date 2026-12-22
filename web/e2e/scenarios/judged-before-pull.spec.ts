import { execFileSync } from 'node:child_process';
import { Page } from '@playwright/test';
import { pulledManifest, pushedImage, pushedImageOfUnknownComposition } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository that enforces policy from the moment it is declared. */
const ENFORCED = 'scenarios/judged';
/** A package no advisory the scenarios seed names. */
const CLEAN = { name: 'scenarios-clean-lib', version: '1.0' };

/** Runs `statement` as the migration role, as only seeding a state needs. */
function seeded(statement: string): void {
  execFileSync('psql', [process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '', '-qc', statement]);
}

/**
 * Runs `act` while work holds back matching what is composed meanwhile against the advisories, as
 * a matching that has not caught up leaves it, then lets the matching run.
 */
async function whileMatchingIsHeldBack(act: () => Promise<void>): Promise<void> {
  seeded(`CREATE FUNCTION scenarios_matching_held_back() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      INSERT INTO outbox_delivery (event_id, subscriber, topic, available_at)
        VALUES (NEW.id, 'intel', NEW.topic, now() + interval '1 hour');
      RETURN NEW;
    END $$;
    CREATE TRIGGER scenarios_matching_held_back AFTER INSERT ON outbox FOR EACH ROW
      WHEN (NEW.topic = 'components.extracted') EXECUTE FUNCTION scenarios_matching_held_back();`);
  try {
    await act();
  } finally {
    seeded(MATCHING_RELEASED);
  }
}

/** Drops the trigger and releases what it held back; changes nothing once done, so it can run twice. */
const MATCHING_RELEASED = `DROP TRIGGER IF EXISTS scenarios_matching_held_back ON outbox;
  DROP FUNCTION IF EXISTS scenarios_matching_held_back();
  UPDATE outbox_delivery SET available_at = now()
    WHERE subscriber = 'intel' AND topic = 'components.extracted' AND delivered_at IS NULL;`;

test.afterEach(() => seeded(MATCHING_RELEASED));

async function signedInWithEnforcedRepository(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${ENFORCED};read=${OPERATOR};write=${OPERATOR};enforce`);
}

/** The artefact's holding in the enforced repository, as the artefact page lists it. */
function holding(page: Page) {
  return page
    .getByRole('region', { name: /^In \d+ repositor/ })
    .getByRole('listitem')
    .filter({ hasText: ENFORCED });
}

test('an artefact pushed with no finding into an enforcing repository is judged before its first pull', async ({
  page,
}) => {
  test.setTimeout(120_000);
  await signedInWithEnforcedRepository(page);
  const digest = await pushedImage(page.request, OPERATOR, ENFORCED, `clean-${Date.now()}`, [
    CLEAN,
  ]);

  await expect
    .poll(
      async () => {
        await page.goto(`/supply/artefacts/${digest}`);
        return holding(page).innerText();
      },
      { timeout: 60_000 },
    )
    .toContain('Compliant');
  await expect(holding(page)).toContainText(/As of advisory set \d+, policy version \d+/);
  await expectAccessible(page, 'an artefact judged compliant');
  expect((await pulledManifest(page.request, OPERATOR, ENFORCED, digest)).status).toBe(200);
});

test('an artefact of unknown composition is judged and refused under the rule that asks for a known one', async ({
  page,
}) => {
  test.setTimeout(120_000);
  await signedInWithEnforcedRepository(page);
  const digest = await pushedImageOfUnknownComposition(
    page.request,
    OPERATOR,
    ENFORCED,
    `unknown-${Date.now()}`,
  );

  await expect
    .poll(async () => (await pulledManifest(page.request, OPERATOR, ENFORCED, digest)).status, {
      timeout: 60_000,
    })
    .toBe(403);
  await page.goto(`/supply/artefacts/${digest}`);
  await expect(holding(page)).toContainText(/As of advisory set \d+, policy version \d+/);
  await expectAccessible(page, 'an artefact of unknown composition, refused');
});

test('an artefact composed but not matched yet reads as pending, and its pull waits for the match', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedInWithEnforcedRepository(page);
  let digest = '';

  await whileMatchingIsHeldBack(async () => {
    digest = await pushedImage(page.request, OPERATOR, ENFORCED, `unmatched-${Date.now()}`, [
      CLEAN,
    ]);
    await expect
      .poll(
        async () => {
          await page.goto(`/supply/artefacts/${digest}`);
          return holding(page).innerText();
        },
        { timeout: 60_000 },
      )
      .toContain('Pending: it is not matched against the advisories yet.');
    await expectAccessible(page, 'an artefact composed but not matched yet');
    expect((await pulledManifest(page.request, OPERATOR, ENFORCED, digest)).status).toBe(503);
  });

  await expect
    .poll(
      async () => {
        await page.goto(`/supply/artefacts/${digest}`);
        return holding(page).innerText();
      },
      { timeout: 60_000 },
    )
    .toContain('Compliant');
  expect((await pulledManifest(page.request, OPERATOR, ENFORCED, digest)).status).toBe(200);
});
