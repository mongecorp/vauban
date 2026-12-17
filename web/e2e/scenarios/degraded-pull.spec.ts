import { execFileSync } from 'node:child_process';
import { pulledManifest, pushedImageOfUnknownComposition } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, expectAccessible, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository that enforces policy from the moment it is declared. */
const ENFORCED = 'scenarios/degraded';

/** Runs `act` while work is stopped, so nothing pushed meanwhile is judged before it ends. */
async function whileWorkIsStopped<T>(act: () => Promise<T>): Promise<T> {
  execFileSync('docker', ['pause', 'scenarios-work']);
  try {
    return await act();
  } finally {
    execFileSync('docker', ['unpause', 'scenarios-work']);
  }
}

test('a pull served without a verdict degrades pull enforcement, said politely', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${ENFORCED};read=${OPERATOR};write=${OPERATOR};enforce`);

  const pulled = await whileWorkIsStopped(async () => {
    const tag = `degraded-${Date.now()}`;
    await pushedImageOfUnknownComposition(page.request, OPERATOR, ENFORCED, tag);
    return pulledManifest(page.request, OPERATOR, ENFORCED, tag);
  });
  expect(pulled.status).toBe(200);

  await expect
    .poll(
      async () => {
        const answer = await page.request.get('/api/overview');
        const body = (await answer.json()) as { health: { degraded: { layer: string }[] } };
        return body.health.degraded.map((degraded) => degraded.layer);
      },
      { timeout: 150_000, intervals: [5_000] },
    )
    .toContain('pullEnforcement');
  await page.goto('/supply/waivers');
  await page
    .getByRole('navigation', { name: 'Supply' })
    .getByRole('link', { name: 'Overview' })
    .click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Overview');
  const status = page.getByRole('main').getByRole('status');
  await expect(status).toContainText('Degraded: pull enforcement');
  await expect(
    status
      .getByRole('region', { name: /^Degraded: pull enforcement/ })
      .getByRole('button', { name: 'Not now' }),
  ).toBeVisible();
  await expect(status).toContainText('Being unevaluable is not a refusal');
  await expect(status).toHaveAttribute('aria-live', 'polite');
  await expectAccessible(page, 'a degraded Overview');
});
