import { execFileSync } from 'node:child_process';
import { pulledManifest, pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository that enforces policy from the moment it is declared. */
const ENFORCED = 'scenarios/degraded';
/** A package no advisory of the scenarios' feed affects. */
const CLEAN = { name: 'scenarios-clean-lib', version: '1.0' };

/** Runs `act` while work is stopped, so nothing pushed meanwhile is judged before it ends. */
async function whileWorkIsStopped<T>(act: () => Promise<T>): Promise<T> {
  execFileSync('docker', ['pause', 'scenarios-work']);
  try {
    return await act();
  } finally {
    execFileSync('docker', ['unpause', 'scenarios-work']);
  }
}

test('a pull of an artefact not analysed yet is refused while policy evaluates it, then decided by its verdict', async ({
  page,
}) => {
  test.setTimeout(180_000);
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${ENFORCED};read=${OPERATOR};write=${OPERATOR};enforce`);
  const tag = `degraded-${Date.now()}`;

  const pulled = await whileWorkIsStopped(async () => {
    await pushedImage(page.request, OPERATOR, ENFORCED, tag, [CLEAN]);
    return pulledManifest(page.request, OPERATOR, ENFORCED, tag);
  });
  expect(pulled.status).toBe(503);

  await expect
    .poll(async () => (await pulledManifest(page.request, OPERATOR, ENFORCED, tag)).status, {
      timeout: 150_000,
      intervals: [5_000],
    })
    .toBe(200);
});
