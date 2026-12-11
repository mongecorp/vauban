import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';

test('an administrator sees how far the install has come from Get started', async ({ page }) => {
  await page.goto('/supply/start');

  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Get started');
  await expect(page.getByText(/^\d of 5$/)).toBeVisible();
  await expect(page.getByRole('heading', { level: 2 })).toHaveText([
    /^[✓○] 1 · Create a repository$/,
    /^[✓○] 2 · Push an artefact$/,
    /^[✓○] 3 · Review its composition$/,
    /^[✓○] 4 · Preview what policy blocks$/,
    /^[✓○] 5 · Turn on enforcement$/,
  ]);
  expect(await accessibilityViolations(page), 'AXE violations on Get started').toEqual([]);
});

test('Get started names how far behind delivery is while it is backed up', async ({ page }) => {
  await page.route('**/api/getting-started', (route) =>
    route.fulfill({
      json: {
        steps: {
          isRepositoryCreated: true,
          isArtefactPushed: true,
          isCompositionReviewed: false,
          isPolicySet: false,
          isEnforcementTurnedOn: false,
        },
        registry: 'vauban.example',
        outbox: { ageSeconds: 1500, thresholdSeconds: 900, isBreaching: true },
      },
    }),
  );
  await page.goto('/supply/start');

  await expect(page.getByText(/^Composition is behind: the outbox is 25 min behind/)).toBeVisible();
  expect(await accessibilityViolations(page), 'AXE violations on Get started').toEqual([]);
});

test('Get started shows a refused read in the server’s words', async ({ page }) => {
  await page.route('**/api/getting-started', (route) =>
    route.fulfill({
      status: 403,
      contentType: 'application/problem+json',
      json: {
        type: 'urn:vauban:problem:not-install-administrator',
        detail: 'Only an install administrator may do this.',
        status: 403,
      },
    }),
  );
  await page.goto('/supply/start');

  await expect(page.getByRole('alert')).toContainText('Only an install administrator may do this.');
  expect(await accessibilityViolations(page), 'AXE violations on Get started').toEqual([]);
});
