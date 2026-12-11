import { execFileSync } from 'node:child_process';
import { expect, Page, test as base } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';

/** What went wrong in the browser while a scenario ran, whatever the scenario asserted. */
interface Breaches {
  readonly console: string[];
  readonly content: string[];
  readonly server: string[];
}

/**
 * A scenario's page, which must end with no console error, no breach of the content security
 * policy and no server error. A refused request is a business outcome the scenario asserts, so
 * the browser's own line for its status is not counted as a console error.
 */
export const test = base.extend<{ page: Page }>({
  page: async ({ page }, use) => {
    const breaches: Breaches = { console: [], content: [], server: [] };
    page.on('console', (message) => {
      if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) {
        breaches.console.push(message.text());
      }
    });
    page.on('pageerror', (error) => breaches.console.push(error.message));
    page.on('response', (response) => {
      if (response.status() >= 500) {
        breaches.server.push(
          `${response.status()} ${response.request().method()} ${response.url()}`,
        );
      }
    });
    await page.exposeFunction('reportViolation', (directive: string) =>
      breaches.content.push(directive),
    );
    await page.addInitScript(() =>
      document.addEventListener('securitypolicyviolation', (event) =>
        (window as unknown as { reportViolation(d: string): void }).reportViolation(
          `${event.violatedDirective} ${event.blockedURI}`,
        ),
      ),
    );

    await use(page);

    expect(breaches.console, 'console errors').toEqual([]);
    expect(breaches.content, 'content security policy violations').toEqual([]);
    expect(breaches.server, 'server errors').toEqual([]);
  },
});

export { expect };

/** Asserts the state the page is in meets WCAG 2.1 AA, at rest: the pointer hovers nothing. */
export async function expectAccessible(page: Page, state: string): Promise<void> {
  await page.mouse.move(0, 0);
  expect(await accessibilityViolations(page), `AXE violations on ${state}`).toEqual([]);
}

/** Applies a repository declaration as a deployment does: the chart's value, through serve's image. */
export function applyDeclaration(declaration: string): void {
  execFileSync('docker', [
    'exec',
    '--env',
    `VAUBAN_REPOSITORIES=${declaration}`,
    'scenarios-serve',
    '/usr/local/bin/vauban',
    'maintain',
    '--apply-declaration',
  ]);
}

/** Waits until work has delivered every event serve has published so far. */
export async function untilWorkCatchesUp(): Promise<void> {
  await expect
    .poll(
      () =>
        execFileSync('psql', [
          process.env['DATABASE_URL'] ?? '',
          '-tAc',
          'SELECT count(*) FROM outbox WHERE parked_at IS NULL',
        ])
          .toString()
          .trim(),
      { timeout: 60_000 },
    )
    .toBe('0');
}
