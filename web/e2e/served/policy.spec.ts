import { expect, test } from '@playwright/test';

test('the shell starts without breaching its own content security policy', async ({ page }) => {
  const violations: string[] = [];
  await page.exposeFunction('reportViolation', (directive: string) => violations.push(directive));
  await page.addInitScript(() =>
    document.addEventListener('securitypolicyviolation', (event) =>
      (window as unknown as { reportViolation(d: string): void }).reportViolation(
        event.violatedDirective,
      ),
    ),
  );

  await page.goto('/login');

  await expect(page.locator('vb-root > *').first()).toBeAttached();
  expect(violations).toEqual([]);
});

test('markup injected into the page cannot run an event handler', async ({ page }) => {
  await page.route('**/login', async (route) => {
    const shell = await route.fetch();
    const injected = (await shell.text()).replace(
      '<vb-root>',
      '<img src="/injected.png" onerror="document.body.dataset.injected = 1"><vb-root>',
    );
    await route.fulfill({ response: shell, body: injected });
  });

  await page.goto('/login');
  await page.waitForLoadState('load');

  const hasRun = await page.evaluate(() => document.body.dataset['injected'] !== undefined);
  expect(hasRun).toBe(false);
});

test('a script cannot write a string into the page as markup', async ({ page }) => {
  await page.goto('/login');

  const isRefused = await page.evaluate(() => {
    try {
      document.createElement('div').innerHTML = '<b>written from data</b>';
      return false;
    } catch (refusal) {
      return refusal instanceof TypeError;
    }
  });

  expect(isRefused).toBe(true);
});

test('a frame injected into the page is not loaded', async ({ page }) => {
  const violations: string[] = [];
  await page.exposeFunction('reportViolation', (directive: string) => violations.push(directive));
  await page.addInitScript(() =>
    document.addEventListener('securitypolicyviolation', (event) =>
      (window as unknown as { reportViolation(d: string): void }).reportViolation(
        event.effectiveDirective,
      ),
    ),
  );
  await page.route('**/login', async (route) => {
    const shell = await route.fetch();
    const injected = (await shell.text()).replace(
      '<vb-root>',
      '<iframe src="/favicon.ico"></iframe><vb-root>',
    );
    await route.fulfill({ response: shell, body: injected });
  });

  await page.goto('/login');
  await page.waitForLoadState('load');

  await expect.poll(() => violations).toContain('frame-src');
});
