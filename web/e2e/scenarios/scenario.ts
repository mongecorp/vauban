import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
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

/** Lets more than five minutes pass since the principal last proved it is them. */
export function letFiveMinutesPass(principal: string): void {
  execFileSync('psql', [
    process.env['DATABASE_URL'] ?? '',
    '-qc',
    `UPDATE session SET second_step_at = now() - interval '6 minutes'
       WHERE principal_id = (SELECT id FROM principal WHERE name = '${principal}')`,
  ]);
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

/** Where the scenarios' docker client keeps its logins, apart from the machine's own. */
const DOCKER_CONFIG = mkdtempSync(join(tmpdir(), 'scenarios-docker-'));

/** Runs a command a page told the person to run, its arguments as the page spells them. */
export function run(command: string, input?: string | Buffer): void {
  const [program, ...args] = command.split(' ');
  execFileSync(program, args, {
    input,
    stdio: ['pipe', 'inherit', 'inherit'],
    env: { ...process.env, DOCKER_CONFIG },
  });
}

/** Builds a one-file image under the name given, as a person builds the image they push. */
export function buildImage(image: string): void {
  const context = mkdtempSync(join(tmpdir(), 'scenarios-image-'));
  writeFileSync(join(context, 'hello'), image);
  run(`docker import - ${image}`, execFileSync('tar', ['-c', '-C', context, 'hello']));
}
