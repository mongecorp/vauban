import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const PUBLISHED = 'scenarios/narrow-maven';

test.beforeAll(() => {
  applyDeclaration(`${PUBLISHED};ecosystem=maven;read=${OPERATOR};write=${OPERATOR}`);
});

test('Get set up wraps the labels of the buttons that copy what Maven and Gradle publish with, 320 px wide', async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 800 });
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/supply/settings/tokens');

  for (const name of [
    'Copy the distributionManagement for pom.xml',
    'Copy the publishing block for build.gradle.kts',
  ]) {
    const copy = page.getByRole('button', { name });
    await expect(copy).toBeVisible();
    const shown = (await copy.boundingBox())!;
    expect(shown.x + shown.width).toBeLessThanOrEqual(320);
  }
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
    ),
  ).toBe(false);
});
