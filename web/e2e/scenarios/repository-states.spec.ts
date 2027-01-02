import { Browser, Page } from '@playwright/test';
import { pulledManifest, pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test, whileServeIsStopped } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const KEPT = 'scenarios/kept';
const RETIRED = 'scenarios/retired';
const NEVER_DECLARED = 'scenarios/never-declared';
const MIRRORED = 'scenarios/mirrored';
const CONFIGURED = 'scenarios/configured';
const HELD = 'scenarios/nearly-full';
const SWITCHED = 'scenarios/switched';

test.use({
  refusals: [
    `404 GET /api/repositories/${NEVER_DECLARED}`,
    `409 PUT /api/repository-enforcement/${SWITCHED}`,
  ],
});

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** Opens a repository's page and waits until it has read the repository. */
async function opened(page: Page, repository: string): Promise<void> {
  await page.goto(`/repositories/${repository}`);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(repository);
  await expect(page.getByText('Kind', { exact: true })).toBeVisible();
}

/** A person the operator invited, who joined by the link and is signed in on `page`. */
async function joined(browser: Browser, page: Page): Promise<string> {
  const name = `robin-${Date.now()}`;
  const administrator = await (await browser.newContext()).newPage();
  await signedIn(administrator);
  await administrator.goto('/settings/principals');
  await administrator.getByRole('button', { name: 'Invite a person' }).click();
  await administrator.getByLabel('Name of the person to invite').fill(name);
  await administrator.getByRole('button', { name: 'Invite', exact: true }).click();
  const link = await administrator.getByText(/\/join#/).textContent();
  await administrator.context().close();
  await page.goto(link!.trim());
  await page.getByLabel('Choose a password (required)').fill('violet tractor mumbles quietly');
  await page.getByRole('button', { name: 'Join' }).click();
  await expect(page.getByRole('button', { name: `Signed in as ${name}` })).toBeVisible();
  return name;
}

test('repositories that cannot be read are said to be unavailable for now', async ({ page }) => {
  await signedIn(page);
  await page.goto('/waivers');
  await whileServeIsStopped(async () => {
    await page
      .getByRole('navigation', { name: 'Vauban' })
      .getByRole('link', { name: 'Repositories' })
      .click();
    await expect(
      page.getByText('The repositories are unavailable for now. Try again in a moment.'),
    ).toBeVisible();
    await expectAccessible(page, 'Repositories, unavailable');
  });
});

test('a name no repository starts with says no repository matches', async ({ page }) => {
  await signedIn(page);
  applyDeclaration(`${KEPT};read=${OPERATOR}`);
  await page.goto('/repositories');
  await expect(page.getByRole('link', { name: KEPT })).toBeVisible();

  await page.getByLabel('Name starts with').fill('no-such-');

  await expect(page.getByText('No repository matches.')).toBeVisible();
  await expectAccessible(page, 'Repositories, no match');
});

test('a repository its configuration no longer declares is listed as no longer declared', async ({
  page,
}) => {
  await signedIn(page);
  applyDeclaration(`${KEPT};read=${OPERATOR},${RETIRED};read=${OPERATOR}`);
  applyDeclaration(`${KEPT};read=${OPERATOR}`);

  await page.goto('/repositories');

  await expect(page.getByRole('row', { name: RETIRED })).toContainText('No longer declared');
  await expectAccessible(page, 'Repositories, one no longer declared');
});

test('a repository no one declared is said not to be declared', async ({ page }) => {
  await signedIn(page);

  await page.goto(`/repositories/${NEVER_DECLARED}`);

  await expect(
    page.getByText(`No repository you may read is declared as ${NEVER_DECLARED}.`),
  ).toBeVisible();
  await expectAccessible(page, 'A repository, not declared');
});

test('a repository its configuration no longer declares is kept read-only', async ({ page }) => {
  await signedIn(page);
  applyDeclaration(`${KEPT};read=${OPERATOR},${RETIRED};read=${OPERATOR}`);
  applyDeclaration(`${KEPT};read=${OPERATOR}`);

  await opened(page, RETIRED);

  await expect(
    page.getByText(
      'No longer declared: kept as it was, read-only, until its configuration declares it again.',
    ),
  ).toBeVisible();
  await expectAccessible(page, 'A repository, no longer declared');
});

test('a person who may not set policy is told what switching enforcement needs', async ({
  page,
  browser,
}) => {
  const person = await joined(browser, page);
  applyDeclaration(`${KEPT};read=${OPERATOR}+${person}`);

  await opened(page, KEPT);

  await expect(page.getByRole('definition').filter({ hasText: 'Not enforced' })).toContainText(
    'Turning enforcement on needs the set-policy permission on this repository.',
  );
  await expect(page.getByRole('button', { name: 'Enforce policy…' })).toHaveCount(0);
  await expectAccessible(page, 'A repository, enforcement not switchable');
});

test('a repository whose configuration enforces policy says so', async ({ page }) => {
  await signedIn(page);
  applyDeclaration(`${CONFIGURED};read=${OPERATOR};set-policy=${OPERATOR};enforce`);

  await opened(page, CONFIGURED);

  await expect(page.getByText('Enforced, set by configuration')).toBeVisible();
  await expectAccessible(page, 'A repository, enforcement set by configuration');
});

test('a repository near its quota warns that pushes are refused at the limit', async ({ page }) => {
  await signedIn(page);
  applyDeclaration(`${HELD};read=${OPERATOR};write=${OPERATOR};quota=1MiB`);
  await pushedImage(page.request, OPERATOR, HELD, `nearly-full-${Date.now()}`, [
    { name: 'scenarios-quota-lib', version: '1.0' },
  ]);
  const read = await page.request.get(`/api/repositories/${HELD}`);
  const { quota } = (await read.json()) as { quota: { usedBytes: number } };
  applyDeclaration(`${HELD};read=${OPERATOR};write=${OPERATOR};quota=${quota.usedBytes}`);

  await opened(page, HELD);

  await expect(page.getByText(/held — pushes are refused at the limit/)).toBeVisible();
  await expectAccessible(page, 'A repository, near its quota');
});

test('a remote whose upstream failed says it serves from cache', async ({ page }) => {
  await signedIn(page);
  applyDeclaration(`${MIRRORED}=registry.invalid/library;read=${OPERATOR}`);
  const pulled = await pulledManifest(page.request, OPERATOR, MIRRORED, 'latest');
  expect(pulled.status).not.toBe(200);

  await opened(page, MIRRORED);

  await expect(page.getByText(/^\s*Unreachable — serving from cache since /)).toBeVisible();
  await expectAccessible(page, 'A repository, upstream unreachable');
});

test('a remote in the list names its upstream and whether it answers', async ({ page }) => {
  await signedIn(page);
  applyDeclaration(
    [
      `${MIRRORED}=registry.invalid/library;read=${OPERATOR}`,
      `scenarios/npmjs=registry.invalid;ecosystem=npm;read=${OPERATOR}`,
      `scenarios/central=repository.invalid/maven2;ecosystem=maven;read=${OPERATOR}`,
    ].join(','),
  );
  const pulled = await pulledManifest(page.request, OPERATOR, MIRRORED, 'latest');
  expect(pulled.status).not.toBe(200);

  await page.goto('/repositories');

  await expect(page.getByRole('row', { name: MIRRORED })).toContainText(
    /From registry\.invalid\/library ·\s+Unreachable — serving from cache since .* UTC/,
  );
  await expect(page.getByRole('row', { name: 'scenarios/npmjs' })).toContainText(
    'From registry.invalid · Not asked yet',
  );
  await expect(page.getByRole('row', { name: 'scenarios/central' })).toContainText(
    'From repository.invalid/maven2 · Not asked yet',
  );
  await expectAccessible(page, 'Repositories, remotes');
});

test('a virtual repository in the list names its members in the order a pull resolves through them', async ({
  page,
}) => {
  await signedIn(page);
  applyDeclaration(
    [
      `scenarios/npm-internal;ecosystem=npm;read=${OPERATOR}`,
      `scenarios/npmjs=registry.invalid;ecosystem=npm;read=${OPERATOR}`,
      `scenarios/npm=[scenarios/npmjs+scenarios/npm-internal];ecosystem=npm;read=${OPERATOR}`,
      `scenarios/maven-releases;ecosystem=maven;read=${OPERATOR}`,
      `scenarios/central=repository.invalid/maven2;ecosystem=maven;read=${OPERATOR}`,
      `scenarios/maven=[scenarios/central+scenarios/maven-releases];ecosystem=maven;read=${OPERATOR}`,
    ].join(','),
  );

  await page.goto('/repositories');

  await expect(
    page.getByText('Resolves through scenarios/npm-internal, then scenarios/npmjs'),
  ).toBeVisible();
  await expect(
    page.getByText('Resolves through scenarios/maven-releases, then scenarios/central'),
  ).toBeVisible();
  await expectAccessible(page, 'Repositories, virtual ones');
});

test('enforcing a repository whose configuration took over meanwhile shows the server’s words', async ({
  page,
}) => {
  await signedIn(page);
  applyDeclaration(`${SWITCHED};read=${OPERATOR};set-policy=${OPERATOR}`);
  await opened(page, SWITCHED);
  await page.getByRole('button', { name: 'Enforce policy…' }).click();
  const enforcement = page.getByRole('dialog', { name: `Enforce policy on ${SWITCHED}?` });
  await expect(enforcement.getByRole('button', { name: 'Enforce policy' })).toBeEnabled();
  applyDeclaration(`${SWITCHED};read=${OPERATOR};set-policy=${OPERATOR};enforce=off`);

  await enforcement.getByRole('button', { name: 'Enforce policy' }).click();

  await expect(enforcement).toContainText(
    "This repository's configuration says whether it enforces policy; change it there.",
  );
  await expectAccessible(page, 'A repository, enforcing refused');
});

const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };
const RELEASE_SIGNER = {
  identity: 'https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main',
  issuer: 'https://token.actions.githubusercontent.com',
};

const RELEASE_WORKFLOW = {
  workflow: 'https://github.com/acme/app/.github/workflows/release.yml',
  issuer: 'https://token.actions.githubusercontent.com',
};

/** Declares whom `repository` trusts over the version in force, as an administrator's client would. */
async function declareTrust(page: Page, repository: string, signers: object[]): Promise<void> {
  const read = await page.request.get(`/api/repository-trust/${repository}`);
  const answer = await page.request.put(`/api/repository-trust/${repository}`, {
    headers: { ...SAME_ORIGIN, 'if-match': read.headers()['etag'] ?? '' },
    data: { signers },
  });
  expect(answer.status(), await answer.text()).toBe(204);
}

test('a repository that names no signer says it trusts none, and what that means', async ({
  page,
}) => {
  await signedIn(page);
  await opened(page, CONFIGURED);

  const trust = page.getByRole('region', { name: 'Signers it trusts' });
  await expect(trust).toContainText(
    'It trusts no signer, so a rule requiring a signature refuses everything pulled from it.',
  );
  await expectAccessible(page, 'Repository, trusting no signer');
});

test('a repository names each signer it trusts, with the issuer that vouches for it', async ({
  page,
}) => {
  await signedIn(page);
  applyDeclaration(`${KEPT};read=${OPERATOR};set-policy=${OPERATOR}`);
  await declareTrust(page, KEPT, [RELEASE_SIGNER, RELEASE_WORKFLOW]);
  try {
    await opened(page, KEPT);

    const trust = page.getByRole('region', { name: 'Signers it trusts' });
    await expect(trust).toContainText(RELEASE_SIGNER.identity);
    await expect(trust).toContainText(`identity issued by ${RELEASE_SIGNER.issuer}`);
    await expect(trust).toContainText(
      `${RELEASE_WORKFLOW.workflow} workflow on any version tag, identity issued by ${RELEASE_WORKFLOW.issuer}`,
    );
    await expectAccessible(page, 'Repository, trusting a signer');
  } finally {
    await declareTrust(page, KEPT, []);
  }
});
