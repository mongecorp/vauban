import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { applyDeclaration, buildImage, expect, expectAccessible, run, test } from './scenario';

test.use({ permissions: ['clipboard-read', 'clipboard-write'] });

test('an operator follows Get started from a fresh install to an image pushed and pulled with their own token, then may turn on enforcement', async ({
  page,
}) => {
  const tag = `${Date.now()}`;
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page).toHaveURL(/\/supply\/start$/);
  await expect(page.getByRole('main').getByText('0 of 5')).toBeVisible();

  await page.getByRole('button', { name: 'Copy the repository declaration' }).click();
  applyDeclaration(await clipboardOf(page));
  await page.reload();
  await expect(page.getByRole('main').getByText('1 of 5')).toBeVisible();
  await expectAccessible(page, 'Get started, a repository declared');

  await page.getByRole('button', { name: 'Copy the docker login command' }).click();
  const login = await clipboardOf(page);
  await page.getByRole('button', { name: 'Copy the docker push command' }).click();
  const push = (await clipboardOf(page)).replace('<tag>', tag);
  await page.getByRole('link', { name: 'Get set up' }).click();
  await page.getByLabel('Name (required)').fill(`laptop-${tag}`);
  await page.getByRole('button', { name: 'Create token' }).click();
  await page.getByRole('button', { name: `Copy the token laptop-${tag}` }).click();
  const token = await clipboardOf(page);

  run(`${login} --password-stdin`, token);
  const image = push.replace('docker push ', '');
  buildImage(image);
  run(push);
  run(`docker image rm ${image}`);
  run(`docker pull ${image}`);

  const questions: string[] = [];
  page.once('dialog', (question) => {
    questions.push(question.message());
    void question.accept();
  });
  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: /^Get started/ })
    .click();
  expect(questions).toEqual([
    `Leave? The token laptop-${tag} is shown only here, and leaving loses it.`,
  ]);
  await expect(page.getByRole('listitem').filter({ hasText: 'Push an artefact' })).toContainText(
    'Done',
  );
  await expectAccessible(page, 'Get started, an artefact pushed');

  await page.goto('/supply/repositories/released');
  await expect(page.getByRole('button', { name: 'Enforce policy…' })).toBeVisible();
});

async function clipboardOf(page: Page): Promise<string> {
  return page.evaluate(() => navigator.clipboard.readText());
}
