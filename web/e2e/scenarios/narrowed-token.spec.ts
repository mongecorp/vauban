import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { applyDeclaration, buildImage, expect, expectAccessible, run, test } from './scenario';

test.use({ permissions: ['clipboard-read', 'clipboard-write'] });

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository the token is narrowed to, and one its owner may also write but the token may not. */
const IN_REACH = 'scenarios/narrowed-in';
const OUT_OF_REACH = 'scenarios/narrowed-out';

test('a token narrowed to one repository pushes there and is refused anywhere else', async ({
  page,
}) => {
  const tag = `${Date.now()}`;
  const name = `build-box-${tag}`;
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(
    `${IN_REACH};read=${OPERATOR};write=${OPERATOR},${OUT_OF_REACH};read=${OPERATOR};write=${OPERATOR}`,
  );

  await page.goto('/supply/settings/tokens');
  await page.getByLabel('Name (required)').fill(name);
  await page.getByLabel(`read on ${IN_REACH}`).check();
  await page.getByLabel(`write on ${IN_REACH}`).check();
  await expectAccessible(page, 'Get set up, a token being narrowed');
  await page.getByRole('button', { name: 'Create token' }).click();
  await page.getByRole('button', { name: `Copy the token ${name}` }).click();
  const token = await clipboardOf(page);
  await page.getByRole('button', { name: 'Copy the docker login command' }).click();
  const login = await clipboardOf(page);
  const registry = login.split(' ')[2];

  run(`${login} --password-stdin`, token);
  const inReach = `${registry}/${IN_REACH}:${tag}`;
  buildImage(inReach);
  run(`docker push ${inReach}`);
  const outOfReach = `${registry}/${OUT_OF_REACH}:${tag}`;
  run(`docker tag ${inReach} ${outOfReach}`);

  expect(() => run(`docker push ${outOfReach}`)).toThrow();
});

async function clipboardOf(page: Page): Promise<string> {
  return page.evaluate(() => navigator.clipboard.readText());
}
