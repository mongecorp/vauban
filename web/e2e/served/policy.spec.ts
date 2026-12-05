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
  await page.goto('/login');

  const hasRun = await page.evaluate(async () => {
    const holder = document.createElement('div');
    holder.innerHTML = '<img src="/injected.png" onerror="document.body.dataset.injected = 1">';
    const image = holder.querySelector('img')!;
    await new Promise((settle) => image.addEventListener('error', settle));
    document.body.append(holder);
    return document.body.dataset['injected'] !== undefined;
  });

  expect(hasRun).toBe(false);
});
