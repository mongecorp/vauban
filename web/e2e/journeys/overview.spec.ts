import { expect, test } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';

test('an administrator sees how the platform is working and what changed since yesterday', async ({
  page,
}) => {
  await page.goto('/supply/start');
  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Overview' })
    .click();

  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Overview');
  const health = page.getByRole('list', { name: 'Health' });
  await expect(health).toContainText(/Feed|No advisory feed has synced yet/);
  await expect(health).toContainText(/Outbox \d+ (s|min|h|d) behind/);
  const changes = page.getByRole('region', { name: 'Since yesterday' });
  await expect(changes).toContainText(/\d+ artefacts ingested/);
  await expect(changes).toContainText(/\d+ ingested with composition undetermined/);
  await expect(changes).toContainText(/\d+ waivers expiring soon/);
  expect(await accessibilityViolations(page), 'AXE violations on Overview').toEqual([]);
});
