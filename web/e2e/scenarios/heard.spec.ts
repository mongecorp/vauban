import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { APIRequestContext, Page, request as requests } from '@playwright/test';
import { clientBearer, pulledManifest, pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  announced,
  applyDeclaration,
  expect,
  forgetWhatWasGivenUpOn,
  listenForAnnouncements,
  syncAdvisory,
  test,
  untilVerdictInputChangesAreJudged,
  untilWorkHasCaughtUp,
  whileADeliveryIsGivenUpOn,
} from './scenario';
import { toasts } from '../toasts';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
/** A repository that enforces policy, where the operator may waive. */
const WAIVABLE = 'scenarios/heard';
/** Where an artefact is promoted from, and the released repository it is promoted into. */
const STAGED = 'scenarios/heard-staged';
const RELEASED = 'scenarios/heard-released';
/** A repository anyone may read, and a remote that pulls through from it. */
const ORIGIN = 'scenarios/heard-origin';
const MIRROR = 'scenarios/heard-mirror';
const REGISTRY = process.env['VAUBAN_REGISTRY_URL'] ?? '';
const OCI_MANIFEST = 'application/vnd.oci.image.manifest.v1+json';
const OCI_INDEX = 'application/vnd.oci.image.index.v1+json';
/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

test.use({ refusals: ['401 POST /api/session', '422 POST /api/policy-previews'] });

test.afterEach(forgetWhatWasGivenUpOn);

async function signedIn(page: Page): Promise<void> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
}

/** Opens the denial a pull of an artefact with an unfixed finding is refused with. */
async function openedADenial(page: Page): Promise<void> {
  applyDeclaration(`${WAIVABLE};read=${OPERATOR};write=${OPERATOR};waive=${OPERATOR};enforce`);
  syncAdvisory({
    id: 'SCENARIOS-HEARD-1',
    modified: '2026-12-16T00:00:00Z',
    summary: 'A flaw in scenarios-heard-lib that no release has fixed yet.',
    affected: [
      {
        package: { ecosystem: 'Debian:12', name: 'scenarios-heard-lib' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
      },
    ],
  });
  const digest = await pushedImage(page.request, OPERATOR, WAIVABLE, `heard-${Date.now()}`, [
    { name: 'scenarios-heard-lib', version: '1.0' },
  ]);
  let address = '';
  await expect
    .poll(
      async () => {
        const pulled = await pulledManifest(page.request, OPERATOR, WAIVABLE, digest);
        address = pulled.refusal?.errors[0]?.detail.address ?? '';
        return pulled.status;
      },
      { timeout: 60_000 },
    )
    .toBe(403);
  await page.goto(new URL(address).pathname);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Refused by policy');
}

/** Runs `act` while a rule refuses what has a critical finding, then puts the policy back. */
async function whileCriticalIsRefused(page: Page, act: () => Promise<void>): Promise<void> {
  const inForce = await page.request.get('/api/policy');
  const { text } = (await inForce.json()) as { text: string };
  const save = async (policy: string) => {
    const etag = (await page.request.get('/api/policy')).headers()['etag'] ?? '';
    const answer = await page.request.put('/api/policy', {
      headers: { ...SAME_ORIGIN, 'if-match': etag, 'content-type': 'text/plain' },
      data: policy,
    });
    expect([200, 204], await answer.text()).toContain(answer.status());
    await untilVerdictInputChangesAreJudged();
  };
  await save(`${text}
[[rules]]
id = "heard-${Date.now()}"
author = "${OPERATOR}"
modified_at = "2026-12-16T00:00:00Z"

[rules.rule]
kind = "severity_threshold"
minimum = "critical"
`);
  try {
    await act();
  } finally {
    await save(text);
  }
}

test('a wrong password is announced without moving to it', async ({ page }) => {
  await page.goto('/login');
  await page.getByLabel('Name').fill(OPERATOR);
  await page.getByLabel('Password (required)').fill('not the password');

  await listenForAnnouncements(page);

  await page.getByRole('button', { name: 'Sign in', exact: true }).click();

  await expect(page.getByRole('alert')).toBeVisible();
  const refusal = await page.getByRole('alert').innerText();
  await expect.poll(() => announced(page)).toContain(refusal.trim().replace(/\s+/g, ' '));
});

test('the sign-in button keeps the focus while it is sent, and once it is refused', async ({
  page,
}) => {
  await page.goto('/login');
  await page.getByLabel('Name').fill(OPERATOR);
  await page.getByLabel('Password (required)').fill('not the password');
  let answer = () => {};
  const held = new Promise<void>((resolve) => (answer = resolve));
  await page.route('**/api/session', async (route) => {
    await held;
    await route.continue();
  });
  const button = page.locator('button[type="submit"]');
  await button.focus();

  await page.keyboard.press('Enter');

  await expect(button).toHaveText('Signing in…');
  await expect(button).toHaveAttribute('aria-busy', 'true');
  await expect(button).toBeFocused();
  answer();
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(button).toHaveText('Sign in');
  await expect(button).toBeFocused();
});

test('the password reveal says whether the password is shown', async ({ page }) => {
  await page.goto('/login');
  const reveal = page.getByRole('button', { name: 'Show password' });
  await expect(reveal).toHaveAttribute('aria-pressed', 'false');

  await reveal.focus();
  await page.keyboard.press('Space');

  await expect(reveal).toHaveAttribute('aria-pressed', 'true');
});

test('a denial reads its heading first, then its reference', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  await whileCriticalIsRefused(page, async () => {
    await openedADenial(page);

    const headings = await page.getByRole('main').getByRole('heading').allInnerTexts();
    expect(headings[0]).toBe('Refused by policy');
    await expect(page.getByRole('main')).toContainText(/dn_\w+/);
  });
});

test('an empty justification is refused with its field', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  await whileCriticalIsRefused(page, async () => {
    await openedADenial(page);
    const justification = page.getByLabel('Justification (required)');
    await justification.focus();
    await page.getByLabel('Expires on (required)').focus();

    await page.getByRole('button', { name: 'Review' }).click();

    await expect(justification).toHaveAttribute('aria-invalid', 'true');
    await expect(justification).toHaveAccessibleDescription(/required/i);
  });
});

test('a draft policy that cannot be read is refused aloud, and stays as typed', async ({
  page,
}) => {
  await signedIn(page);
  await page.goto('/supply/policies');
  const text = page.getByRole('textbox', { name: 'Policy as text' });
  await expect(text).toHaveValue(/\[\[rules\]\]/);
  await text.fill('rules = 3');

  await listenForAnnouncements(page);

  await page.getByRole('button', { name: 'Save…' }).click();

  await expect(page.getByRole('alert')).toBeVisible();
  const refusal = await page.getByRole('alert').innerText();
  await expect.poll(() => announced(page)).toContain(refusal.trim().replace(/\s+/g, ' '));
  await expect(text).toHaveValue('rules = 3');
});

test('the save dialog takes focus, and gives it back to Save… once cancelled', async ({ page }) => {
  await signedIn(page);
  await page.goto('/supply/policies');
  const text = page.getByRole('textbox', { name: 'Policy as text' });
  await expect(text).toHaveValue(/\[\[rules\]\]/);
  await text.fill(`${await text.inputValue()}\n`);
  const save = page.getByRole('button', { name: 'Save…' });
  await save.click();
  const dialog = page.getByRole('dialog', { name: 'Save this policy?' });
  await expect(dialog).toBeVisible();
  await expect
    .poll(() => dialog.evaluate((open) => open.contains(document.activeElement)))
    .toBe(true);

  await page.keyboard.press('Escape');

  await expect(dialog).toBeHidden();
  await expect(save).toBeFocused();
});

/** An artefact held in a repository it may be promoted from, into a released one, opened. */
async function openedAPromotableArtefact(page: Page): Promise<string> {
  applyDeclaration(
    `${STAGED};read=${OPERATOR};write=${OPERATOR},${RELEASED};immutable;read=${OPERATOR};promote=${OPERATOR}`,
  );
  const digest = await pushedImage(page.request, OPERATOR, STAGED, `heard-${Date.now()}`, [
    { name: 'scenarios-heard-promoted-lib', version: '1.0' },
  ]);
  await page.goto(`/supply/artefacts/${digest}`);
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  return digest;
}

test('an artefact’s verdict is said in words', async ({ page }) => {
  await signedIn(page);

  await openedAPromotableArtefact(page);

  await expect(page.getByRole('main')).toContainText(
    /Compliant|Non-compliant|Not evaluated|Pending/,
  );
});

test('deliveries given up on are said in words, with how to release them', async ({ page }) => {
  await signedIn(page);

  await whileADeliveryIsGivenUpOn(async () => {
    await page.goto('/supply');

    await expect(page.getByRole('list', { name: 'Health' })).toMatchAriaSnapshot(`
      - list "Health":
        - listitem: /Outbox .+ behind; .+ given up on. release .+ documentation’s steps for VaubanOutboxParked/
    `);
  });
});

test('the promotion dialog takes focus, and gives it back to Promote… once cancelled', async ({
  page,
}) => {
  await signedIn(page);
  await openedAPromotableArtefact(page);
  const promote = page.getByRole('button', { name: `Promote into ${RELEASED}` });
  await promote.click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toBeVisible();
  await expect
    .poll(() => dialog.evaluate((open) => open.contains(document.activeElement)))
    .toBe(true);

  await page.keyboard.press('Escape');

  await expect(dialog).toBeHidden();
  await expect(promote).toBeFocused();
});

test('a granted waiver is announced', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  await whileCriticalIsRefused(page, async () => {
    await openedADenial(page);
    await page
      .getByLabel('Justification (required)')
      .fill('Accepted until the upstream fix ships.');
    const inAMonth = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
    await page.getByLabel('Expires on (required)').fill(inAMonth);
    await page.getByRole('button', { name: 'Review' }).click();

    await listenForAnnouncements(page);

    await page.getByRole('button', { name: 'Grant waiver' }).click();

    await expect(toasts(page)).toHaveText('Waiver granted.');
    await expect.poll(() => announced(page)).toContain('Waiver granted.');
  });
});

test('focus stays with a waiver once it is granted', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  await whileCriticalIsRefused(page, async () => {
    await openedADenial(page);
    await page
      .getByLabel('Justification (required)')
      .fill('Accepted until the upstream fix ships.');
    const inAMonth = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
    await page.getByLabel('Expires on (required)').fill(inAMonth);
    await page.getByRole('button', { name: 'Review' }).click();

    await page.getByRole('button', { name: 'Grant waiver' }).click();

    await expect(toasts(page)).toHaveText('Waiver granted.');
    expect(await page.evaluate(() => document.activeElement === document.body)).toBe(false);
  });
});

test('what a promotion preview foresees is announced once', async ({ page }) => {
  await signedIn(page);
  await openedAPromotableArtefact(page);
  const preview = page.getByRole('button', { name: `Preview promotion into ${RELEASED}` });
  await expect(preview).toBeVisible();
  await listenForAnnouncements(page);

  await preview.click();

  await expect(page.getByRole('status').filter({ hasText: RELEASED })).toBeVisible();
  const foreseen = await page.getByRole('status').filter({ hasText: RELEASED }).innerText();
  await expect.poll(() => announced(page)).toBe(foreseen.replace(/\s+/g, ' ').trim());
});

/** The registry, as a client holding a token for `repository` reaches it. */
async function registryFor(
  page: Page,
  repository: string,
): Promise<{ registry: APIRequestContext; auth: Record<string, string> }> {
  const bearer = await clientBearer(page.request, OPERATOR, repository);
  return {
    registry: await requests.newContext({ baseURL: REGISTRY }),
    auth: { authorization: `Bearer ${bearer}` },
  };
}

function digestOf(content: Buffer): string {
  return `sha256:${createHash('sha256').update(content).digest('hex')}`;
}

/** Pushes `content` as a blob of `repository`, and says what a manifest lists it as. */
async function pushedBlob(
  page: Page,
  repository: string,
  content: Buffer,
): Promise<{ digest: string; size: number }> {
  const { registry, auth } = await registryFor(page, repository);
  const started = await registry.post(`/v2/${repository}/blobs/uploads/`, { headers: auth });
  const location = new URL(started.headers()['location'] ?? '', REGISTRY);
  location.searchParams.set('digest', digestOf(content));
  const put = await registry.put(`${location.pathname}${location.search}`, {
    headers: { ...auth, 'content-type': 'application/octet-stream' },
    data: content,
    timeout: 600_000,
  });
  expect(put.status(), await put.text()).toBe(201);
  return { digest: digestOf(content), size: content.length };
}

/** Pushes `manifest` into `repository` as `reference`, and answers its digest. */
async function pushedManifest(
  page: Page,
  repository: string,
  reference: string,
  manifest: object,
): Promise<string> {
  const { registry, auth } = await registryFor(page, repository);
  const content = Buffer.from(JSON.stringify(manifest));
  const put = await registry.put(`/v2/${repository}/manifests/${reference}`, {
    headers: { ...auth, 'content-type': manifest['mediaType' as keyof object] },
    data: content,
  });
  expect(put.status(), await put.text()).toBe(201);
  return digestOf(content);
}

/** How a multi-arch index lists the image `digest` of `repository` for `platform`. */
async function listed(
  page: Page,
  repository: string,
  digest: string,
  platform: { architecture: string; os: string },
): Promise<object> {
  const { registry, auth } = await registryFor(page, repository);
  const manifest = await registry.get(`/v2/${repository}/manifests/${digest}`, {
    headers: { ...auth, accept: OCI_MANIFEST },
  });
  return { mediaType: OCI_MANIFEST, digest, size: (await manifest.body()).length, platform };
}

/** Removes the image `digest` from the remote, as if it had expired there. */
function expiredFromTheMirror(digest: string): void {
  execFileSync('psql', [
    process.env['VAUBAN_MIGRATION_DATABASE_URL'] ?? '',
    '-qc',
    `WITH expired AS (
       SELECT manifest.repository_id, manifest.artefact_id FROM manifest
       JOIN artefact ON artefact.id = manifest.artefact_id
       JOIN repository ON repository.id = manifest.repository_id
       WHERE repository.name = '${MIRROR}' AND artefact.digest = '${digest}'),
     unlisted AS (
       DELETE FROM manifest_reference USING expired
       WHERE manifest_reference.repository_id = expired.repository_id
         AND manifest_reference.artefact_id = expired.artefact_id)
     DELETE FROM manifest USING expired
     WHERE manifest.repository_id = expired.repository_id
       AND manifest.artefact_id = expired.artefact_id`,
  ]);
}

/** Previews the promotion of the artefact `digest` into the released repository, listening. */
async function previewedFrom(page: Page, digest: string, repository: string): Promise<void> {
  await page.goto(`/supply/artefacts/${digest}`);
  const source = page
    .locator('div')
    .filter({ has: page.getByText(`From ${repository}`, { exact: true }) })
    .last();
  const preview = source.getByRole('button', { name: `Preview promotion into ${RELEASED}` });
  await expect(preview).toBeVisible();
  await listenForAnnouncements(page);
  await preview.click();
}

test('a promotion refused for an attestation too large to be read is announced', async ({
  page,
}) => {
  test.setTimeout(300_000);
  await signedIn(page);
  applyDeclaration(
    `${STAGED};read=${OPERATOR};write=${OPERATOR},${RELEASED};immutable;read=${OPERATOR};promote=${OPERATOR}`,
  );
  const tag = `heard-attested-${Date.now()}`;
  const image = await pushedImage(page.request, OPERATOR, STAGED, tag, [
    { name: 'scenarios-heard-promoted-lib', version: '1.0' },
  ]);
  const statement = await pushedBlob(
    page,
    STAGED,
    Buffer.concat([
      Buffer.from(
        `{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://spdx.dev/Document","subject":[{"name":"${tag}","digest":{"sha256":"${image.slice(7)}"}}],"predicate":{"padding":"`,
      ),
      Buffer.alloc(256 * 1024 * 1024 + 4096, 'x'),
      Buffer.from('"}}'),
    ]),
  );
  const config = await pushedBlob(
    page,
    STAGED,
    Buffer.from('{"architecture":"unknown","os":"unknown"}'),
  );
  const attestation = await pushedManifest(page, STAGED, `${tag}-attestation`, {
    schemaVersion: 2,
    mediaType: OCI_MANIFEST,
    config: { mediaType: 'application/vnd.oci.image.config.v1+json', ...config },
    layers: [
      {
        mediaType: 'application/vnd.in-toto+json',
        ...statement,
        annotations: { 'in-toto.io/predicate-type': 'https://spdx.dev/Document' },
      },
    ],
  });
  const index = await pushedManifest(page, STAGED, `${tag}-index`, {
    schemaVersion: 2,
    mediaType: OCI_INDEX,
    manifests: [
      await listed(page, STAGED, image, { architecture: 'amd64', os: 'linux' }),
      {
        ...(await listed(page, STAGED, attestation, { architecture: 'unknown', os: 'unknown' })),
        annotations: {
          'vnd.docker.reference.type': 'attestation-manifest',
          'vnd.docker.reference.digest': image,
        },
      },
    ],
  });
  await untilWorkHasCaughtUp();

  await previewedFrom(page, index, STAGED);

  const refusal = page.getByRole('status').filter({ hasText: 'too large to be read' });
  await expect(refusal).toContainText('one attestation may be at most 256 MiB.');
  await expect.poll(() => announced(page)).toContain(await refusal.innerText());
});

test('a promotion refused for an image its source does not hold is announced', async ({ page }) => {
  test.setTimeout(180_000);
  await signedIn(page);
  const VAUBAN = process.env['VAUBAN_URL'] ?? '';
  applyDeclaration(
    [
      `${ORIGIN};anonymous-read;read=${OPERATOR};write=${OPERATOR}`,
      `${MIRROR}=${VAUBAN}/${ORIGIN};read=${OPERATOR};promote=${OPERATOR}`,
      `${RELEASED};immutable;read=${OPERATOR};promote=${OPERATOR}`,
    ].join(','),
  );
  const tag = `heard-multi-${Date.now()}`;
  const lib = [{ name: 'scenarios-heard-promoted-lib', version: '1.0' }];
  const amd64 = await pushedImage(page.request, OPERATOR, ORIGIN, `${tag}-amd64`, lib);
  const arm64 = await pushedImage(page.request, OPERATOR, ORIGIN, `${tag}-arm64`, lib);
  const index = await pushedManifest(page, ORIGIN, tag, {
    schemaVersion: 2,
    mediaType: OCI_INDEX,
    manifests: [
      await listed(page, ORIGIN, amd64, { architecture: 'amd64', os: 'linux' }),
      await listed(page, ORIGIN, arm64, { architecture: 'arm64', os: 'linux' }),
    ],
  });
  const { status } = await pulledManifest(page.request, OPERATOR, MIRROR, tag);
  expect(status).toBe(200);
  await untilWorkHasCaughtUp();
  const { registry, auth } = await registryFor(page, ORIGIN);
  expect(
    (await registry.delete(`/v2/${ORIGIN}/manifests/${arm64}`, { headers: auth })).status(),
  ).toBe(202);
  expiredFromTheMirror(arm64);
  await untilWorkHasCaughtUp();

  await previewedFrom(page, index, MIRROR);

  const refusal = page.getByRole('status').filter({ hasText: 'does not hold' });
  await expect(refusal).toContainText('linux/arm64');
  await expect.poll(() => announced(page)).toContain(await refusal.innerText());
});
