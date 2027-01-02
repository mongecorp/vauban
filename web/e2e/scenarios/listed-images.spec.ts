import { Page } from '@playwright/test';
import { pulledManifest, pushedImage, pushedIndex } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const VAUBAN = process.env['VAUBAN_URL'] ?? '';
/** A repository anyone may read, which the remote below pulls through from. */
const ORIGIN = 'scenarios/listed-origin';
/** A remote whose upstream is the repository above, as Vauban serves it. */
const MIRROR = 'scenarios/listed-mirror';

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(
    [
      `${ORIGIN};anonymous-read;read=${OPERATOR};write=${OPERATOR}`,
      `${MIRROR}=${VAUBAN}/${ORIGIN};read=${OPERATOR}`,
    ].join(','),
  );
}

test('the page of a multi-arch image lists its images, and the one a remote has not downloaded yet', async ({
  page,
}) => {
  test.setTimeout(120_000);
  await signedIn(page);
  const stamp = Date.now();
  const pushed = (architecture: string) =>
    pushedImage(page.request, OPERATOR, ORIGIN, `${architecture}-${stamp}`, [
      { name: 'scenarios-listed-lib', version: '1.0' },
    ]);
  const images = { amd64: await pushed('amd64'), arm64: await pushed('arm64') };
  const tag = `multi-${stamp}`;
  const index = await pushedIndex(page.request, OPERATOR, ORIGIN, tag, images);
  for (const reference of [tag, images.amd64]) {
    const pulled = await pulledManifest(page.request, OPERATOR, MIRROR, reference);
    expect(pulled.status).toBe(200);
  }

  await page.goto(`/artefacts/${index}`);

  const listed = page.getByRole('region', { name: 'Lists 2 images' });
  const [amd64, arm64] = [
    listed.getByRole('listitem').filter({ hasText: 'linux/amd64' }),
    listed.getByRole('listitem').filter({ hasText: 'linux/arm64' }),
  ];
  await expect(amd64).toContainText(`Held locally in ${MIRROR} and ${ORIGIN}`);
  await expect(arm64).toContainText(`Held locally in ${ORIGIN}`);
  await expect(arm64).toContainText(
    `Not held locally in ${MIRROR} yet: it is downloaded from ${VAUBAN.replace(/^https:\/\//, '')}/${ORIGIN} when it is first pulled`,
  );
  await expect(page.getByRole('list', { name: 'Composition' })).toHaveText(
    'Each image it lists has its own composition.',
  );
  await expect(page.getByText('Each image it lists is judged on its own.')).toHaveCount(2);
  const findings = page.getByRole('tabpanel', { name: /^Findings/ });
  await expect(findings.getByRole('link', { name: 'linux/amd64' })).toBeVisible();
  await expect(findings.getByRole('link', { name: 'linux/arm64' })).toBeVisible();
  await expect(page.getByRole('tab', { name: 'Composition' })).toHaveCount(0);
  await expect(page.getByText('Not evaluated')).toHaveCount(0);
  await expectAccessible(page, 'Artefact, a multi-arch image');

  await arm64.getByRole('link').click();

  await expect(page).toHaveURL(new RegExp(`${encodeURIComponent(images.arm64)}|${images.arm64}`));
  await expect(page.getByText(images.arm64, { exact: true })).toBeVisible();
  await expect(page.getByRole('region', { name: /^Lists/ })).toHaveCount(0);
});
