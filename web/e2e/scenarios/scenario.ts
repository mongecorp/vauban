import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, Locator, Page, test as base } from '@playwright/test';
import { accessibilityViolations } from '../a11y/axe';

/** What went wrong in the browser while a scenario ran, whatever the scenario asserted. */
interface Breaches {
  readonly console: string[];
  readonly content: string[];
  readonly refusals: string[];
  readonly server: string[];
}

/**
 * A refusal a scenario expects, as `STATUS METHOD PATH`: `403 POST /api/tokens`, or
 * `502 POST /api/session` while serve is stopped. A `*` stands for one segment of the path, so
 * `404 DELETE /api/tokens/*` names the refusal whatever the token.
 */
type Refusal = string;

/** Whether a scenario stopped serve, so the edge answers 502 to whatever the page reads. */
let isServeStopped = false;

/** Signed out, the shell asks for the session and is refused it. */
const SIGNED_OUT: Refusal = '401 GET /api/session';

/**
 * A scenario's page, which must end with no console error, no breach of the content security
 * policy, no server error, no refusal the scenario did not expect, and nothing typed into a form
 * written to the console. The browser's own line for a refused request is not an error: the
 * refusal itself is judged instead.
 */
export const test = base.extend<{ page: Page; refusals: Refusal[] }>({
  refusals: [[], { option: true }],
  page: async ({ page, refusals }, use) => {
    const breaches: Breaches = { console: [], content: [], refusals: [], server: [] };
    const expected = new Set([SIGNED_OUT, ...refusals]);
    const logged: string[] = [];
    const typed = new Set<string>();
    page.on('console', (message) => {
      logged.push(message.text());
      if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) {
        breaches.console.push(message.text());
      }
    });
    page.on('pageerror', (error) => breaches.console.push(error.message));
    page.on('response', (response) => {
      const answer = `${response.status()} ${response.request().method()} ${new URL(response.url()).pathname}`;
      if ([...expected].some((refusal) => isAnswered(refusal, answer))) {
        return;
      }
      if (response.status() === 502 && isServeStopped) {
        return;
      }
      if (response.status() >= 500) {
        breaches.server.push(answer);
      } else if (response.status() >= 400) {
        breaches.refusals.push(answer);
      }
    });
    await page.exposeFunction('reportViolation', (directive: string) =>
      breaches.content.push(directive),
    );
    await page.exposeFunction('reportTyped', (value: string) => typed.add(value));
    await page.addInitScript(() => {
      const report = window as unknown as {
        reportViolation(directive: string): void;
        reportTyped(value: string): void;
      };
      document.addEventListener('securitypolicyviolation', (event) =>
        report.reportViolation(`${event.violatedDirective} ${event.blockedURI}`),
      );
      document.addEventListener(
        'input',
        (event) => {
          const value = (event.target as HTMLInputElement | null)?.value;
          if (typeof value === 'string' && value.length >= 4) {
            report.reportTyped(value);
          }
        },
        true,
      );
    });

    await use(page);

    expect(breaches.console, 'console errors').toEqual([]);
    expect(breaches.content, 'content security policy violations').toEqual([]);
    expect(breaches.server, 'server errors').toEqual([]);
    expect(breaches.refusals, 'refusals the scenario did not expect').toEqual([]);
    const leaked = logged.filter((text) => [...typed].some((value) => text.includes(value)));
    expect(leaked, 'console lines holding what was typed into a form').toEqual([]);
  },
});

export { expect };

/** Whether `answer` is the refusal named, a `*` in its path standing for any one segment. */
function isAnswered(refusal: Refusal, answer: string): boolean {
  const segments = refusal.split('*').map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'));
  return new RegExp(`^${segments.join('[^/ ]+')}$`).test(answer);
}

/** Asserts the state the page is in meets WCAG 2.1 AA, the pointer left where the person left it. */
export async function expectAccessible(page: Page, state: string): Promise<void> {
  expect(await accessibilityViolations(page), `AXE violations on ${state}`).toEqual([]);
}

/**
 * Applies a repository declaration as a deployment does: the chart's value, through serve's image,
 * with the access declared apart when there is any.
 */
export function applyDeclaration(declaration: string, access?: object): void {
  execFileSync(
    'docker',
    [
      'exec',
      '--interactive',
      '--env',
      `VAUBAN_REPOSITORIES=${declaration}`,
      ...(access ? ['--env', 'VAUBAN_ACCESS_FILE=/dev/stdin'] : []),
      'scenarios-serve',
      '/usr/local/bin/vauban',
      'maintain',
      '--apply-declaration',
    ],
    { input: access ? JSON.stringify(access) : '' },
  );
}

/**
 * Publishes `records` on the scenarios' advisory feed, beside every record published before them,
 * then syncs the feed as maintain's schedule does.
 */
export function syncAdvisory(...records: { id: string }[]): void {
  const directory = mkdtempSync(join(tmpdir(), 'scenarios-advisory-'));
  const files = records.map((record) => join(directory, `${record.id}.json`));
  records.forEach((record, at) => writeFileSync(files[at], JSON.stringify(record)));
  execFileSync('zip', ['-qj', scenariosFeed(), ...files]);
  maintained();
}

/** Takes the record `id` out of the scenarios' advisory feed, then syncs the feed as maintain does. */
export function unlistAdvisory(id: string): void {
  execFileSync('zip', ['-qd', scenariosFeed(), `${id}.json`]);
  maintained();
}

function scenariosFeed(): string {
  return join(process.env['VAUBAN_SCENARIOS_MIRROR'] ?? '', 'scenarios', 'all.zip');
}

/** Runs maintenance, as its schedule does, the scenarios' advisory feed on its list. */
export function maintained(): void {
  execFileSync('docker', [
    'exec',
    '--env',
    'VAUBAN_ADVISORY_FEEDS=scenarios',
    '--env',
    'VAUBAN_ADVISORY_MIRROR=/mirror',
    'scenarios-serve',
    '/usr/local/bin/vauban',
    'maintain',
  ]);
}

/** Runs `statement` as the migration role, as only seeding a state needs; answers what it reads. */
function seeded(statement: string): string {
  return execFileSync('psql', [
    process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '',
    '-qtAc',
    statement,
  ]).toString();
}

/** Runs `act` as on an install whose feeds never synced, then gives the feeds back. */
export async function whileNoFeedHasSynced(act: () => Promise<void>): Promise<void> {
  const kept = seeded("SELECT coalesce(json_agg(feed), '[]') FROM feed").trim();
  seeded('DELETE FROM feed');
  try {
    await act();
  } finally {
    seeded(
      `INSERT INTO feed SELECT * FROM json_populate_recordset(NULL::feed, '${kept}') ON CONFLICT DO NOTHING`,
    );
  }
}

/** Runs `act` with every feed last refreshed more than a day ago, then refreshes them again. */
export async function whileTheFeedsAreADayOld(act: () => Promise<void>): Promise<void> {
  seeded("UPDATE feed SET last_refreshed_at = now() - interval '25 hours'");
  try {
    await act();
  } finally {
    seeded('UPDATE feed SET last_refreshed_at = now()');
  }
}

/** Has `administrator` invite a person as `name`, who joins by the link and is signed in on `page`. */
export async function joined(administrator: Page, page: Page, name: string): Promise<void> {
  await administrator.goto('/settings/principals');
  await administrator.getByRole('button', { name: 'Invite a person' }).click();
  await administrator.getByLabel('Name of the person to invite').fill(name);
  await administrator.getByRole('button', { name: 'Invite', exact: true }).click();
  const link = await administrator.getByText(/\/join#/).textContent();
  await page.goto(link!.trim());
  await page.getByLabel('Choose a password (required)').fill('violet tractor mumbles quietly');
  await page.getByRole('button', { name: 'Join' }).click();
  await expect(page.getByRole('button', { name: `Signed in as ${name}` })).toBeVisible();
}

/** Leaves sign-up open or closed, whatever an earlier scenario left, as an administrator does. */
export async function signUpLeft(page: Page, state: 'open' | 'closed'): Promise<void> {
  await page.goto('/settings/principals');
  await page.getByRole('tab', { name: /^Sign-up/ }).click();
  await expect(page.getByText(/^Sign-up is (open|closed)\.$/)).toBeVisible();
  const toggle = page.getByRole('button', {
    name: state === 'open' ? 'Open sign-up' : 'Close sign-up',
  });
  if (await toggle.isVisible()) {
    await toggle.click();
  }
  await expect(page.getByText(`Sign-up is ${state}.`)).toBeVisible();
}

/** Runs `act` while serve is stopped, as an outage leaves the edge with nothing to answer. */
export async function whileServeIsStopped(act: () => Promise<void>): Promise<void> {
  execFileSync('docker', ['stop', 'scenarios-serve']);
  isServeStopped = true;
  try {
    await act();
  } finally {
    execFileSync('docker', ['start', 'scenarios-serve']);
    await untilServeAnswers();
    isServeStopped = false;
  }
}

/**
 * Runs `act` against a serve started without the settings `left` matches, as an operator who
 * never set them runs it, then gives the scenarios their serve back.
 */
export async function whileServeRunsWithout(left: RegExp, act: () => Promise<void>): Promise<void> {
  const inspected = (format: string) =>
    execFileSync('docker', ['inspect', '-f', format, 'scenarios-serve']).toString().trim();
  const settings = (JSON.parse(inspected('{{json .Config.Env}}')) as string[]).filter(
    (setting) => !left.test(setting),
  );
  await whileServeIsStopped(async () => {
    execFileSync('docker', [
      'run',
      '-d',
      '--name',
      'scenarios-serve-unset',
      '--network',
      'host',
      '--volumes-from',
      'scenarios-serve',
      ...settings.flatMap((setting) => ['--env', setting]),
      inspected('{{.Config.Image}}'),
      'serve',
    ]);
    try {
      await untilServeAnswers();
      await act();
    } finally {
      execFileSync('docker', ['rm', '-f', 'scenarios-serve-unset']);
    }
  });
}

/** Runs `act` against a serve that names no public address, nor the provider that needs one. */
export async function whileServeNamesNoPublicAddress(act: () => Promise<void>): Promise<void> {
  await whileServeRunsWithout(/^VAUBAN_(PUBLIC_URL|OIDC_[A-Z_]+)=/, act);
}

/** Waits until serve answers through the edge, signed out. */
async function untilServeAnswers(): Promise<void> {
  await expect
    .poll(async () => (await fetch(`${process.env['VAUBAN_URL']}/api/session`)).status, {
      timeout: 30_000,
    })
    .toBe(401);
}

/** Runs `act` while work is stopped, so nothing published meanwhile is delivered before it ends. */
export async function whileWorkIsStopped(act: () => Promise<void>): Promise<void> {
  execFileSync('docker', ['pause', 'scenarios-work']);
  try {
    await act();
  } finally {
    execFileSync('docker', ['unpause', 'scenarios-work']);
  }
}

/** Runs `act` with an event parked, as one is after failing every retry, then removes it. */
export async function whileADeliveryIsGivenUpOn(act: () => Promise<void>): Promise<void> {
  execFileSync('psql', [
    process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '',
    '-qc',
    `INSERT INTO outbox (id, topic, payload, parked_at, failure)
       VALUES (gen_random_uuid(), 'artefact.holdings_changed', '{}', now(), '${GIVEN_UP}')`,
  ]);
  try {
    await act();
  } finally {
    forgetWhatWasGivenUpOn();
  }
}

/** Removes the event parked above; changes nothing once done, so it can run after every test. */
export function forgetWhatWasGivenUpOn(): void {
  execFileSync('psql', [
    process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '',
    '-qc',
    `DELETE FROM outbox WHERE failure = '${GIVEN_UP}'`,
  ]);
}

const GIVEN_UP = 'parked by a scenario of the Overview';

/**
 * Runs `act` while a waiver of `advisory` across `repository`, expiring in `days`, is in force,
 * granted and then revoked through the API.
 */
export async function whileAWaiverIsInForce(
  page: Page,
  waiver: { repository: string; advisory: string; days: number },
  act: () => Promise<void>,
): Promise<void> {
  const granted = await page.request.post('/api/waivers', {
    headers: { 'sec-fetch-site': 'same-origin' },
    data: {
      advisory: waiver.advisory,
      scope: { kind: 'repository', repository: waiver.repository },
      repository: waiver.repository,
      justification: 'Accepted until the upstream fix ships.',
      expiresAt: new Date(Date.now() + waiver.days * 24 * 60 * 60 * 1000).toISOString(),
    },
  });
  expect(granted.status(), await granted.text()).toBeLessThan(300);
  const { id } = (await granted.json()) as { id: string };
  try {
    await act();
  } finally {
    await page.request.delete(`/api/waivers/${id}`, {
      headers: { 'sec-fetch-site': 'same-origin' },
    });
  }
}

/** Forgets every sign-in and sign-up attempt counted so far, as a day passing does. */
export function letTheThrottleForget(): void {
  execFileSync('psql', [
    process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '',
    '-qc',
    'DELETE FROM sign_in_throttle',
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

/** Lets more than five minutes pass since the principal last proved it is them. */
export function letFiveMinutesPass(principal: string): void {
  execFileSync('psql', [
    process.env['DATABASE_URL'] ?? '',
    '-qc',
    `UPDATE session SET second_step_at = now() - interval '6 minutes'
       WHERE principal_id = (SELECT id FROM principal WHERE name = '${principal}')`,
  ]);
}

/**
 * Waits until work has delivered everything due so far, whatever its topic; fails at once, naming
 * it, on a delivery work gave up on, since it will never deliver it.
 */
export async function untilWorkHasCaughtUp(): Promise<void> {
  const deadline = Date.now() + 60_000;
  while (dueDeliveries() !== '0') {
    expect(deliveriesGivenUpOn(), 'deliveries work gave up on').toBe('');
    expect(Date.now(), 'work delivers what is due within a minute').toBeLessThan(deadline);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

function dueDeliveries(): string {
  return execFileSync('psql', [
    process.env['DATABASE_URL'] ?? '',
    '-tAc',
    'SELECT count(*) FROM outbox WHERE available_at <= now()',
  ])
    .toString()
    .trim();
}

/** Each delivery work parked, as `<subscriber> gave up on <topic>: <failure>`. */
function deliveriesGivenUpOn(): string {
  return execFileSync('psql', [
    process.env['DATABASE_URL'] ?? '',
    '-tAc',
    `SELECT coalesce(string_agg(subscriber || ' gave up on ' || topic || ': ' || failure, '; '), '')
       FROM outbox_delivery WHERE parked_at IS NOT NULL`,
  ])
    .toString()
    .trim();
}

/** Waits until work has judged again after every policy or waiver change published so far. */
export async function untilVerdictInputChangesAreJudged(): Promise<void> {
  await expect
    .poll(
      () =>
        execFileSync('psql', [
          process.env['DATABASE_URL'] ?? '',
          '-tAc',
          "SELECT count(*) FROM outbox WHERE topic = 'verdict_inputs.changed'",
        ])
          .toString()
          .trim(),
      { timeout: 60_000 },
    )
    .toBe('0');
}

/** The elements a screen reader speaks from without the person moving to them. */
const LIVE_REGIONS = '[role="alert"], [role="status"], [aria-live]';

/**
 * Listens from now on for what the page's live regions say that a screen reader announces:
 * whatever an alert says, and what a polite region says once it is already on the page, or only
 * what is added to it where it is not atomic.
 */
export function listenForAnnouncements(page: Page): Promise<void> {
  return page.evaluate((regions) => {
    const heard = window as unknown as { announced: string[] };
    heard.announced = [];
    document.querySelectorAll<HTMLElement>(regions).forEach((region) => {
      region.dataset['heardBefore'] = '';
    });
    const announced = (region: HTMLElement | null | undefined) =>
      region &&
      (region.getAttribute('role') === 'alert' || region.dataset['heardBefore'] !== undefined) &&
      region.textContent?.trim();
    const isSaidWhole = (region: HTMLElement | null | undefined) =>
      region?.getAttribute('aria-atomic') !== 'false';
    new MutationObserver((mutations) => {
      const additions: HTMLElement[] = [];
      for (const mutation of mutations) {
        const node = mutation.target;
        const around = (node instanceof Element ? node : node.parentElement)?.closest<HTMLElement>(
          regions,
        );
        const touched = [isSaidWhole(around) ? around : undefined];
        for (const added of mutation.addedNodes) {
          if (added instanceof HTMLElement) {
            if (announced(around) && !isSaidWhole(around)) {
              additions.push(added);
            }
            touched.push(
              ...(added.matches(regions) ? [added] : []),
              ...added.querySelectorAll<HTMLElement>(regions),
            );
          }
        }
        for (const region of touched) {
          const said = announced(region);
          if (said) {
            heard.announced.push(said.replace(/\s+/g, ' '));
          }
        }
      }
      for (const addition of new Set(additions)) {
        const said = addition.textContent?.trim();
        if (said && !additions.some((other) => other !== addition && other.contains(addition))) {
          heard.announced.push(said.replace(/\s+/g, ' '));
        }
      }
    }).observe(document.body, { childList: true, subtree: true, characterData: true });
  }, LIVE_REGIONS);
}

/** What the page's live regions announced since the listening began. */
export function announced(page: Page): Promise<string> {
  return page.evaluate(() => (window as unknown as { announced: string[] }).announced.join(' '));
}

/**
 * Opens `url` until `shown` of its page holds `seen`, waiting on each opening for the page to
 * read it before opening it again.
 */
export async function openedUntilShown(
  page: Page,
  url: string,
  shown: (page: Page) => Locator,
  seen: string | RegExp,
): Promise<void> {
  await expect(async () => {
    await page.goto(url);
    await expect(shown(page)).toContainText(seen, { useInnerText: true, timeout: 3_000 });
  }).toPass({ timeout: 60_000 });
}
