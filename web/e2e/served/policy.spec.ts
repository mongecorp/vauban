import { expect, Page, test } from '@playwright/test';
import type { components } from '../../../contract/ts/api';

/** Every directive the page breaches from here on, as the browser reports it. */
async function violationsOf(page: Page): Promise<string[]> {
  const violations: string[] = [];
  await page.exposeFunction('reportViolation', (directive: string) => violations.push(directive));
  await page.addInitScript(() =>
    document.addEventListener('securitypolicyviolation', (event) =>
      (window as unknown as { reportViolation(d: string): void }).reportViolation(
        event.violatedDirective,
      ),
    ),
  );
  return violations;
}

const SESSION: components['schemas']['SessionView'] = {
  principal: { id: '01936f6e-0000-7000-8000-000000000001', name: 'alex' },
  affordances: {
    secondFactors: { href: '/api/session/second-factors', method: 'GET' },
    signOut: { href: '/api/session', method: 'DELETE' },
    tokens: { href: '/api/tokens', method: 'GET' },
  },
};

const HOME: components['schemas']['ApiHome'] = { affordances: {} };

/** The image has no API behind it: a session and an API home that offers nothing else. */
async function signedIn(page: Page): Promise<void> {
  await page.route('**/api/**', (route) =>
    route.fulfill({ status: 404, contentType: 'application/problem+json', body: '{}' }),
  );
  await page.route('**/api', (route) => route.fulfill({ json: HOME }));
  await page.route('**/api/session', (route) => route.fulfill({ json: SESSION }));
}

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

test('a signed-in screen renders without breaching the content security policy', async ({
  page,
}) => {
  const violations = await violationsOf(page);
  await signedIn(page);

  await page.goto('/supply');

  await expect(page.getByRole('navigation', { name: 'Supply' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Signed in as alex' })).toBeVisible();
  expect(violations).toEqual([]);
});

test('every style the application adds carries the nonce the shell names', async ({ page }) => {
  await page.goto('/login');
  await expect(page.locator('vb-root > *').first()).toBeAttached();

  const styles = await page.evaluate(() => {
    const named = document.querySelector('vb-root')?.getAttribute('ngCspNonce') ?? null;
    const nonces = [...document.querySelectorAll('style')].map((style) => style.nonce);
    return { named, nonces };
  });

  expect(styles.named).not.toBeNull();
  expect(styles.nonces.length).toBeGreaterThan(0);
  expect(styles.nonces.every((nonce) => nonce === styles.named)).toBe(true);
});

test('a style injected into the shell without its nonce is not applied', async ({ page }) => {
  const violations = await violationsOf(page);
  await page.route('**/login', async (route) => {
    const shell = await route.fetch();
    const injected = (await shell.text()).replace(
      '<vb-root',
      '<style>body { outline: 7px solid rgb(1, 2, 3) }</style><vb-root',
    );
    await route.fulfill({ response: shell, body: injected });
  });

  await page.goto('/login');
  await page.waitForLoadState('load');

  const outline = await page.evaluate(() => getComputedStyle(document.body).outlineWidth);
  expect(outline).not.toBe('7px');
  expect(violations).toContain('style-src-elem');
});

/** The shell as it is served once its styles are held to a nonce: `style-src` without `'unsafe-inline'`. */
async function stylesHeldToANonce(page: Page): Promise<void> {
  await page.route('**/supply', async (route) => {
    const shell = await route.fetch();
    const policy = shell
      .headers()
      ['content-security-policy'].replace(
        "style-src 'self' 'unsafe-inline'",
        "style-src 'self' 'nonce-served'",
      );
    const body = (await shell.text()).replaceAll('VAUBAN_CSP_NONCE', 'served');
    await route.fulfill({
      response: shell,
      body,
      headers: { ...shell.headers(), 'content-security-policy': policy },
    });
  });
}

test('a signed-in screen renders without breaching a policy that holds styles to the nonce', async ({
  page,
}) => {
  const violations = await violationsOf(page);
  await signedIn(page);
  await stylesHeldToANonce(page);

  await page.goto('/supply');

  await expect(page.getByRole('button', { name: 'Signed in as alex' })).toBeVisible();
  expect(violations).toEqual([]);
});

test('a frame injected into the page is not loaded', async ({ page }) => {
  const violations = await violationsOf(page);
  await page.route('**/login', async (route) => {
    const shell = await route.fetch();
    const injected = (await shell.text()).replace(
      '<vb-root',
      '<iframe src="/favicon.ico"></iframe><vb-root',
    );
    await route.fulfill({ response: shell, body: injected });
  });

  await page.goto('/login');
  await page.waitForLoadState('load');

  await expect.poll(() => violations).toContain('frame-src');
});
