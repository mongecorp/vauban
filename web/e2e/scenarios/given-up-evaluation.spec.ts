import { execFileSync } from 'node:child_process';
import { Page, request as requests } from '@playwright/test';
import { clientBearer, pulledManifest, pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test, untilWorkHasCaughtUp } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** Where serve answers the registry API, as the fixtures reach it. */
const REGISTRY = process.env['VAUBAN_REGISTRY_URL'] ?? process.env['VAUBAN_URL'] ?? '';
/** A repository that enforces policy from the moment it is declared. */
const ENFORCED = 'scenarios/given-up';
/** A package no advisory of the scenarios' feed affects. */
const CLEAN = { name: 'scenarios-clean-lib', version: '1.0' };

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${ENFORCED};read=${OPERATOR};write=${OPERATOR};enforce`);
}

/** Runs `statement` as the migration role, as only seeding a state needs. */
function seeded(statement: string): void {
  execFileSync('psql', [process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '', '-qc', statement]);
}

/**
 * Runs `act` while work gives up on matching what is composed meanwhile, as a matching that failed
 * for good leaves it, then lets an operator's retry match it.
 */
async function whileMatchingIsGivenUp(act: () => Promise<void>): Promise<void> {
  seeded(`CREATE FUNCTION scenarios_matching_given_up() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      INSERT INTO outbox_delivery (event_id, subscriber, topic, parked_at, failure)
        VALUES (NEW.id, 'intel', NEW.topic, now(), 'given up by the scenario');
      RETURN NEW;
    END $$;
    CREATE TRIGGER scenarios_matching_given_up AFTER INSERT ON outbox FOR EACH ROW
      WHEN (NEW.topic = 'components.extracted') EXECUTE FUNCTION scenarios_matching_given_up();`);
  try {
    await act();
  } finally {
    seeded(MATCHING_RESUMED);
  }
}

/** Drops the trigger and unparks what it parked; changes nothing once done, so it can run twice. */
const MATCHING_RESUMED = `DROP TRIGGER IF EXISTS scenarios_matching_given_up ON outbox;
  DROP FUNCTION IF EXISTS scenarios_matching_given_up();
  UPDATE outbox_delivery SET parked_at = NULL, attempts = 0, failure = NULL, available_at = now()
    WHERE failure = 'given up by the scenario';`;

test.afterEach(() => seeded(MATCHING_RESUMED));

/** The artefact's holding in the enforced repository, as the artefact page lists it. */
function holding(page: Page) {
  return page
    .getByRole('region', { name: /^In \d+ repositor/ })
    .getByRole('listitem')
    .filter({ hasText: ENFORCED });
}

/** A pull of `digest` as a client that is no browser makes it: its status, retry hint and words. */
async function pulled(page: Page, digest: string) {
  const bearer = await clientBearer(page.request, OPERATOR, ENFORCED);
  const registry = await requests.newContext({ baseURL: REGISTRY });
  const answer = await registry.get(`/v2/${ENFORCED}/manifests/${digest}`, {
    headers: {
      authorization: `Bearer ${bearer}`,
      accept: 'application/vnd.oci.image.manifest.v1+json',
    },
  });
  const said = {
    status: answer.status(),
    retryAfter: answer.headers()['retry-after'],
    text: await answer.text(),
  };
  await registry.dispose();
  return said;
}

test('an artefact whose matching was given up on is refused for good, and says an operator has to act', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedIn(page);
  let digest = '';

  await whileMatchingIsGivenUp(async () => {
    digest = await pushedImage(page.request, OPERATOR, ENFORCED, `given-up-${Date.now()}`, [CLEAN]);
    await expect
      .poll(
        async () => {
          await page.goto(`/supply/artefacts/${digest}`);
          return holding(page).innerText();
        },
        { timeout: 60_000 },
      )
      .toContain('Could not be evaluated: matching it against the advisories failed.');
    await expectAccessible(page, 'an artefact whose matching was given up on');

    const refused = await pulled(page, digest);

    expect(refused.status).toBe(503);
    expect(refused.retryAfter).toBeUndefined();
    expect(refused.text).toContain(
      'Could not be evaluated: matching it against the advisories failed. An operator has to act before it can be pulled.',
    );
  });

  await expect
    .poll(async () => (await pulledManifest(page.request, OPERATOR, ENFORCED, digest)).status, {
      timeout: 60_000,
    })
    .toBe(200);
});

test('waiting for work names at once a delivery it gave up on', async ({ page }) => {
  test.setTimeout(30_000);
  await signedIn(page);

  await whileMatchingIsGivenUp(async () => {
    await pushedImage(page.request, OPERATOR, ENFORCED, `given-up-${Date.now()}`, [CLEAN]);

    await expect(untilWorkHasCaughtUp()).rejects.toThrow(
      /intel gave up on components\.extracted: given up by the scenario/,
    );
  });
});
