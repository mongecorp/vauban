import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'scenarios/maven-artefacts';
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${REPOSITORY};ecosystem=maven;read=${OPERATOR};write=${OPERATOR}`);
}

/** A Vauban token the signed-in operator creates, as a person does on Get set up. */
async function vaubanToken(page: Page): Promise<string> {
  const created = await page.request.post('/api/tokens', {
    headers: SAME_ORIGIN,
    data: { name: `maven-${Date.now()}`, expiresInDays: 1 },
  });
  expect(created.status(), await created.text()).toBe(201);
  return ((await created.json()) as { secret: string }).secret;
}

/** Deploys the main jar or the pom of com.acme:`artifact`:`version`, as a Maven client puts one. */
async function deployed(
  page: Page,
  artifact: string,
  version: string,
  extension: 'jar' | 'pom',
): Promise<void> {
  const put = await page.request.put(
    `/maven/${REPOSITORY}/com/acme/${artifact}/${version}/${artifact}-${version}.${extension}`,
    {
      headers: { authorization: `Bearer ${await vaubanToken(page)}` },
      data: Buffer.from(`the ${extension} of ${artifact} ${version}`),
    },
  );
  expect(put.status(), await put.text()).toBe(201);
}

test('a deployed release is listed and titled by its group, artifact and version, with no promotion', async ({
  page,
}) => {
  await signedIn(page);
  const artifact = `billing-${Date.now()}`;
  const release = `com.acme:${artifact}:2.4.0`;
  await deployed(page, artifact, '2.4.0', 'jar');

  await page.goto(`/supply/artefacts?q=${encodeURIComponent(release)}`);

  const listed = page.getByRole('row').filter({ hasText: release });
  await expect(listed).toContainText(`Maven archive · in ${REPOSITORY}`);
  await expectAccessible(page, 'Artefacts, a Maven release');

  await listed.getByRole('link', { name: release }).click();

  await expect(page.getByRole('heading', { level: 1, name: release })).toBeVisible();
  await expect(page.getByText('Maven archive')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Promotion' })).toHaveCount(0);
  await expectAccessible(page, 'Artefact, a Maven release');
});

test('a release that holds only a pom is said to leave nothing to judge, on its row and its page', async ({
  page,
}) => {
  await signedIn(page);
  const artifact = `billing-parent-${Date.now()}`;
  const release = `com.acme:${artifact}:3`;
  await deployed(page, artifact, '3', 'pom');

  await page.goto(`/supply/artefacts?q=${encodeURIComponent(release)}`);

  const listed = page.getByRole('row').filter({ hasText: release });
  await expect(listed).toContainText('Nothing to judge — it holds only a pom');
  await expectAccessible(page, 'Artefacts, a release that holds only a pom');

  await listed.getByRole('link', { name: release }).click();

  await expect(page.getByRole('heading', { level: 1, name: release })).toBeVisible();
  await expect(page.getByText('Maven pom')).toBeVisible();
  await expect(page.getByText('It holds only a pom, so there is nothing to judge')).toBeVisible();
  await expect(page.getByRole('tab')).toHaveCount(0);
  await expectAccessible(page, 'Artefact, a release that holds only a pom');
});

test('Get set up offers the Maven repositories a token reads, and an address one is read at', async ({
  page,
}) => {
  await signedIn(page);
  const artifact = `set-up-${Date.now()}`;
  await deployed(page, artifact, '1.0', 'jar');
  const token = await vaubanToken(page);
  await page.goto('/supply/settings/tokens');

  await expect(page.getByLabel('Maven repository')).toHaveText(`${REPOSITORY} — local`);
  await expectAccessible(page, 'Get set up, Maven and Gradle');
  const settings = await page.getByText(/^<settings>/).textContent();
  const address = /<mirrorOf>\*<\/mirrorOf>\s*<url>(.*)<\/url>/.exec(settings ?? '')?.[1];
  const read = await page.request.get(`${address}/com/acme/${artifact}/1.0/${artifact}-1.0.jar`, {
    headers: { authorization: `Basic ${btoa(`${OPERATOR}:${token}`)}` },
  });

  expect(read.status(), await read.text()).toBe(200);
});
