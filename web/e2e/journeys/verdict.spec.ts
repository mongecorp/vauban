import { expect, request as requests, test } from '@playwright/test';
import { clientBearer, pushedImage } from '../fixtures/registry';

const PRINCIPAL = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REPOSITORY = 'journeys/robin';

/** A client with no session: what a CI job or an admission controller is to the API. */
async function sessionless() {
  return requests.newContext({
    baseURL: test.info().project.use.baseURL,
    storageState: { cookies: [], origins: [] },
  });
}

test('a client that presents a bearer token reads the verdict a pull of its tag would meet', async ({
  page,
}) => {
  const tag = `verdict-${Date.now()}`;
  await pushedImage(page.request, PRINCIPAL, REPOSITORY, tag, []);
  const bearer = await clientBearer(page.request, PRINCIPAL, REPOSITORY);
  const client = await sessionless();

  const answered = await client.get(`/api/verdict?repository=${REPOSITORY}&reference=${tag}`, {
    headers: { authorization: `Bearer ${bearer}` },
  });

  expect(answered.status(), await answered.text()).toBe(200);
  expect(((await answered.json()) as { repository: string }).repository).toBe(REPOSITORY);
  await client.dispose();
});

test('a client whose bearer token names nobody is told so', async () => {
  const client = await sessionless();

  const answered = await client.get(`/api/verdict?repository=${REPOSITORY}&reference=latest`, {
    headers: { authorization: 'Bearer not-a-token' },
  });

  expect(answered.status()).toBe(401);
  expect(((await answered.json()) as { type: string }).type).toBe(
    'urn:vauban:problem:token-invalid',
  );
  await client.dispose();
});
