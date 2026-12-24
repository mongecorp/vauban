import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { applyDeclaration, buildImage, expect, expectAccessible, run, test } from './scenario';

test.use({ permissions: ['clipboard-read', 'clipboard-write'] });

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository the person may read and write, so a token narrowed to read reaches less than they do. */
const REPOSITORY = 'scenarios/token-reach';

test('what Get set up says a token will reach is what the token reaches', async ({ page }) => {
  const tag = `${Date.now()}`;
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${REPOSITORY};read=${OPERATOR};write=${OPERATOR}`);
  await page.goto('/supply/settings/tokens');
  await page.getByRole('button', { name: 'Copy the docker login command' }).click();
  const login = await clipboardOf(page);
  const image = `${login.split(' ')[2]}/${REPOSITORY}:${tag}`;
  run(`${login} --password-stdin`, await mintedToken(page, `everything-${tag}`));
  buildImage(image);
  run(`docker push ${image}`);
  run(`docker image rm ${image}`);

  const name = `read-only-${tag}`;
  await page.getByLabel('Name (required)').fill(name);
  await page.getByLabel(`read on ${REPOSITORY}`).check();
  const reach = page
    .getByRole('region', { name: /What this token will reach/i })
    .getByRole('listitem');
  await expect(reach).toHaveCount(1);
  await expect(reach).toHaveText(new RegExp(`^\\s*${REPOSITORY}:\\s*read\\s*$`));
  await expectAccessible(page, 'Get set up, the reach of a token narrowed to read');
  run(`${login} --password-stdin`, await mintedToken(page, name));

  run(`docker pull ${image}`);
  const another = `${image}-again`;
  run(`docker tag ${image} ${another}`);
  expect(() => run(`docker push ${another}`)).toThrow();
});

test('a virtual repository no longer declared is not among what a token reaches', async ({
  page,
}) => {
  const local = `scenarios/reach-kept-${Date.now()}`;
  const virtual = `scenarios/reach-retired-${Date.now()}`;
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  const kept = `${local};ecosystem=npm;read=${OPERATOR};write=${OPERATOR}`;
  applyDeclaration(`${kept},${virtual}=[${local}];ecosystem=npm;read=${OPERATOR}`);
  applyDeclaration(kept);

  await page.goto('/supply/settings/tokens');

  const reach = page.getByRole('region', { name: /What this token will reach/i });
  await expect(reach.getByText(local, { exact: true })).toBeVisible();
  await expect(reach.getByText(virtual, { exact: true })).toHaveCount(0);
});

/** Creates the token named in the form as it stands, and answers the secret Get set up shows once. */
async function mintedToken(page: Page, name: string): Promise<string> {
  await page.getByLabel('Name (required)').fill(name);
  await page.getByRole('button', { name: 'Create token' }).click();
  await page.getByRole('button', { name: `Copy the token ${name}` }).click();
  return clipboardOf(page);
}

async function clipboardOf(page: Page): Promise<string> {
  return page.evaluate(() => navigator.clipboard.readText());
}
