import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const PUBLISHED = 'scenarios/narrow-maven';
const PACKAGES = 'scenarios/narrow-npm';
const IMAGES = 'scenarios/narrow-images';

test.beforeAll(() => {
  applyDeclaration(
    [
      `${PUBLISHED};ecosystem=maven;read=${OPERATOR};write=${OPERATOR}`,
      `${PACKAGES};ecosystem=npm;read=${OPERATOR};write=${OPERATOR}`,
      `${IMAGES};read=${OPERATOR};write=${OPERATOR}`,
    ].join(','),
  );
});

test('Get set up, with a repository of each kind, wraps its copy buttons and does not scroll sideways, 320 px wide', async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 800 });
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  await page.goto('/supply/settings/tokens');

  for (const name of [
    'Copy the docker login command',
    'Copy the .npmrc lines',
    'Copy the settings.xml',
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
