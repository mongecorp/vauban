import { Page } from '@playwright/test';
import { pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/not-compared';
const UBUNTU = { id: 'ubuntu', versionId: '24.04' };

async function signedIn(page: Page): Promise<void> {
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};write=${OPERATOR}`);
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** Pushes an Ubuntu image, whose packages Vauban holds no advisory for. */
async function pushedUbuntu(page: Page): Promise<string> {
  const tag = `ubuntu-${Date.now()}`;
  return pushedImage(
    page.request,
    OPERATOR,
    REPOSITORY,
    tag,
    [
      { name: 'libc6', version: '2.39-0ubuntu8' },
      { name: 'zlib1g', version: '1:1.3.dfsg-3.1ubuntu2' },
    ],
    UBUNTU,
  );
}

test('an image none of whose components was compared with an advisory says so, and what Vauban holds none for', async ({
  page,
}) => {
  await signedIn(page);
  const digest = await pushedUbuntu(page);
  const findings = page.getByRole('tab', { name: /^Findings/ });

  await expect(async () => {
    await page.goto(`/supply/artefacts/${digest}`);
    await findings.click({ timeout: 3_000 });
    await expect(page.getByRole('tabpanel')).toContainText(
      /None of its \d+ components was compared with an advisory: Vauban holds none for Ubuntu\./,
      { timeout: 3_000 },
    );
  }).toPass({ timeout: 60_000 });

  await expect(
    page.getByText(/None of its \d+ components compared with an advisory\./),
  ).toBeVisible();
  await expect(page.getByText('No known advisory affects it')).toBeHidden();
  await expectAccessible(page, 'Artefact, components not compared');
});

test('the artefacts list says how many components of an image were not compared', async ({
  page,
}) => {
  await signedIn(page);
  await pushedUbuntu(page);
  const row = page.getByRole('row').filter({ hasText: REPOSITORY }).first();

  await expect(async () => {
    await page.goto(`/supply/artefacts?repository=${encodeURIComponent(REPOSITORY)}`);
    await expect(row).toContainText(/\d+ not compared/, { timeout: 3_000 });
  }).toPass({ timeout: 60_000 });
});
