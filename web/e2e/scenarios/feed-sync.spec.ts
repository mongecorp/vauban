import { Page } from '@playwright/test';
import { pulledManifest, pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  applyDeclaration,
  expect,
  expectAccessible,
  syncAdvisory,
  test,
  untilVerdictInputChangesAreJudged,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository that enforces policy from the moment it is declared. */
const ENFORCED = 'scenarios/synced';
/** A package no advisory names until the scenario publishes one. */
const LATE = { name: 'scenarios-synced-lib', version: '1.0' };
/** A package no advisory the scenarios publish names. */
const CLEAN = { name: 'scenarios-clean-lib', version: '1.0' };
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

/** The artefact's holding in the enforced repository, as the artefact page lists it. */
function holding(page: Page) {
  return page
    .getByRole('region', { name: /^In \d+ repositor/ })
    .getByRole('listitem')
    .filter({ hasText: ENFORCED });
}

/** Puts in force a rule refusing what has a critical finding, under an id of this run's own. */
async function refusingCriticalFindings(page: Page): Promise<void> {
  const inForce = await page.request.get('/api/policy');
  const { text } = (await inForce.json()) as { text: string };
  const saved = await page.request.put('/api/policy', {
    headers: {
      ...SAME_ORIGIN,
      'if-match': inForce.headers()['etag'] ?? '',
      'content-type': 'text/plain',
    },
    data: `${text}
[[rules]]
id = "synced-${Date.now()}"
author = "${OPERATOR}"
modified_at = "2026-12-15T00:00:00Z"

[rules.rule]
kind = "severity_threshold"
minimum = "critical"
`,
  });
  expect(saved.status(), await saved.text()).toBe(204);
  await untilVerdictInputChangesAreJudged();
}

/** Signs in as the operator and declares the repository that enforces policy. */
async function signedInWithEnforcedRepository(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${ENFORCED};read=${OPERATOR};write=${OPERATOR};enforce`);
}

/** Pushes an image holding `packages` and waits until its holding reads compliant. */
async function judgedCompliant(page: Page, packages: (typeof CLEAN)[]): Promise<string> {
  const digest = await pushedImage(
    page.request,
    OPERATOR,
    ENFORCED,
    `synced-${Date.now()}`,
    packages,
  );
  await expect
    .poll(
      async () => {
        await page.goto(`/supply/artefacts/${digest}`);
        return holding(page).innerText();
      },
      { timeout: 60_000 },
    )
    .toContain('Compliant');
  return digest;
}

/** An advisory published after the scenario's artefacts were judged, affecting `name` below 2.0. */
function advisoryOn(id: string, name: string) {
  return {
    id,
    modified: '2026-12-15T00:00:00Z',
    summary: `A flaw in ${name}, published after the artefact holding it was judged.`,
    affected: [
      {
        package: { ecosystem: 'Debian:12', name },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0' }] }],
      },
    ],
  };
}

test('a feed sync that adds a finding refuses a pull of an artefact judged compliant before it', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedInWithEnforcedRepository(page);
  await refusingCriticalFindings(page);
  const digest = await judgedCompliant(page, [LATE]);
  expect((await pulledManifest(page.request, OPERATOR, ENFORCED, digest)).status).toBe(200);

  syncAdvisory(advisoryOn('SCENARIOS-SYNCED-1', LATE.name));

  await expect
    .poll(async () => (await pulledManifest(page.request, OPERATOR, ENFORCED, digest)).status, {
      timeout: 60_000,
    })
    .toBe(403);
  await page.goto(`/supply/artefacts/${digest}`);
  await expect(holding(page)).toContainText('Non-compliant');
  await expectAccessible(page, 'an artefact refused after a feed sync');
});

test('a feed sync that changes no finding of an artefact leaves its verdict in force', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await signedInWithEnforcedRepository(page);
  const digest = await judgedCompliant(page, [CLEAN]);

  syncAdvisory(advisoryOn('SCENARIOS-SYNCED-2', 'scenarios-elsewhere-lib'));

  await page.goto(`/supply/artefacts/${digest}`);
  await expect(holding(page)).toContainText('Compliant');
  await expect(holding(page)).toContainText(/As of advisory set \d+, policy version \d+/);
  await expectAccessible(page, 'an artefact still compliant after a feed sync');
  expect((await pulledManifest(page.request, OPERATOR, ENFORCED, digest)).status).toBe(200);
});
