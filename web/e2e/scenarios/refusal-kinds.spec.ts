import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { APIRequestContext, Page } from '@playwright/test';
import {
  SCENARIO_BUILD,
  SCENARIO_SIGNER,
  pulledManifest,
  pushedChart,
  pushedImage,
  pushedSigned,
} from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import {
  applyDeclaration,
  expect,
  expectAccessible,
  test,
  untilVerdictInputChangesAreJudged,
  whileWorkIsStopped,
} from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REGISTRY = new URL(process.env['VAUBAN_REGISTRY_URL'] ?? 'http://localhost:8000').host;
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };
const COSIGN = spawnSync('just', ['image', 'cosign-2']).stdout.toString().trim();
/** A package no advisory the scenarios publish affects, so no finding refuses before the rule. */
const UNAFFECTED = [{ name: 'scenarios-kinds-lib', version: '1.0' }];
/** The repositories the scenarios here refuse in, one for each way a signature falls short. */
const REPOSITORIES = [
  'unsigned',
  'stranger',
  'untrusted-key',
  'checking',
  'algorithm',
  'provenance',
  'licence',
  'components',
  'age',
  'advisory-data',
].map((name) => `scenarios/refusal-${name}`);

/** cosign's keys and docker's login, apart from the machine's own. */
const CLIENT = mkdtempSync(join(tmpdir(), 'scenarios-refusal-kinds-'));

/** Runs cosign's own image on `args`, signed in to the registry as the operator. */
function cosign(...args: string[]): void {
  const done = spawnSync('docker', [
    'run',
    '--rm',
    '--network',
    'host',
    '-u',
    `${process.getuid?.() ?? 0}:${process.getgid?.() ?? 0}`,
    '-e',
    'HOME=/client',
    '-e',
    'DOCKER_CONFIG=/client',
    '-e',
    'COSIGN_PASSWORD=',
    '-v',
    `${CLIENT}:/client`,
    '-w',
    '/client',
    COSIGN,
    ...args,
  ]);
  expect(done.status, `${done.stdout}${done.stderr}`).toBe(0);
}

/** Signs `digest` in `repository` with the key `name`, logging nothing, as cosign 2 does by tag. */
function signedWithKey(repository: string, digest: string, name: string): void {
  cosign(
    'sign',
    '--key',
    `${name}.key`,
    '--tlog-upload=false',
    '--allow-http-registry',
    '--yes',
    `${REGISTRY}/${repository}@${digest}`,
  );
}

function publicKey(name: string): string {
  return readFileSync(join(CLIENT, `${name}.pub`)).toString();
}

/** The policy in force, with the version a change must name. */
async function inForce(request: APIRequestContext): Promise<{ etag: string; text: string }> {
  const answer = await request.get('/api/policy');
  return {
    etag: answer.headers()['etag'] ?? '',
    text: ((await answer.json()) as { text: string }).text,
  };
}

async function saved(request: APIRequestContext, text: string): Promise<void> {
  const answer = await request.put('/api/policy', {
    headers: {
      ...SAME_ORIGIN,
      'if-match': (await inForce(request)).etag,
      'content-type': 'text/plain',
    },
    data: text,
  });
  expect([200, 204], await answer.text()).toContain(answer.status());
  await untilVerdictInputChangesAreJudged();
}

/** Runs `act` while the rule `rule`, as the policy's text writes it, is also in force. */
async function whileInForce(page: Page, rule: string, act: () => Promise<void>): Promise<void> {
  const { text } = await inForce(page.request);
  await saved(
    page.request,
    `${text}
[[rules]]
id = "kinds-${Date.now()}"
author = "${OPERATOR}"
modified_at = "2026-12-24T00:00:00Z"

[rules.rule]
${rule}
`,
  );
  try {
    await act();
  } finally {
    await saved(page.request, text);
  }
}

/** Declares whom and what `repository` trusts, over the version it holds now. */
async function trusting(
  request: APIRequestContext,
  repository: string,
  trust: { signers?: (typeof SCENARIO_SIGNER)[]; keys?: string[]; algorithms?: string[] },
): Promise<void> {
  const held = await request.get(`/api/repository-trust/${repository}`);
  expect(held.status(), await held.text()).toBe(200);
  const { version } = (await held.json()) as { version: number };
  const declared = await request.put(`/api/repository-trust/${repository}`, {
    headers: { ...SAME_ORIGIN, 'if-match': `"${version}"` },
    data: { signers: [], keys: [], ...trust },
  });
  expect([200, 204], await declared.text()).toContain(declared.status());
}

/** The page of the denial a pull of `digest` from `repository` meets, once it is refused. */
async function openedDenialOf(page: Page, repository: string, digest: string): Promise<void> {
  let address = '';
  await expect
    .poll(
      async () => {
        const pulled = await pulledManifest(page.request, OPERATOR, repository, digest);
        address = pulled.refusal?.errors[0]?.detail.address ?? '';
        return pulled.status;
      },
      { timeout: 60_000 },
    )
    .toBe(403);
  await page.goto(new URL(address).pathname);
}

/** Opens the Provenance tab of the artefact `digest` until `seen` is in it, as work catches up. */
async function provenanceShown(page: Page, digest: string, seen: string): Promise<void> {
  await expect(async () => {
    await page.goto(`/supply/artefacts/${digest}`);
    const provenance = page.getByRole('tab', { name: 'Provenance' });
    await provenance.click({ timeout: 3_000 });
    await expect(provenance).toHaveAttribute('aria-selected', 'true');
    await expect(page.getByRole('tabpanel')).toContainText(seen, { timeout: 3_000 });
  }).toPass({ timeout: 60_000 });
}

test.describe.configure({ timeout: 120_000 });

test.beforeAll(() => {
  writeFileSync(join(CLIENT, 'config.json'), JSON.stringify({ auths: {} }));
  cosign('generate-key-pair', '--output-key-prefix', 'publisher');
  cosign('generate-key-pair', '--output-key-prefix', 'another');
  applyDeclaration(
    REPOSITORIES.map(
      (repository) =>
        `${repository};read=${OPERATOR};write=${OPERATOR};set-policy=${OPERATOR};enforce`,
    ).join(','),
  );
});

test.beforeEach(async ({ page }) => {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
});

/** Signs the docker client in as the operator with a token, for cosign to push its signatures. */
async function cosignSignedIn(request: APIRequestContext): Promise<void> {
  const minted = await request.post('/api/tokens', {
    headers: SAME_ORIGIN,
    data: { name: `refusal-kinds-${Date.now()}`, expiresInDays: 1 },
  });
  expect(minted.status(), await minted.text()).toBe(201);
  const { secret } = (await minted.json()) as { secret: string };
  const auth = Buffer.from(`${OPERATOR}:${secret}`).toString('base64');
  writeFileSync(join(CLIENT, 'config.json'), JSON.stringify({ auths: { [REGISTRY]: { auth } } }));
}

test.describe('a refusal for want of a signature', () => {
  const RULE = 'kind = "signature_required"';

  test('says an unsigned image is unsigned, and how to sign it', async ({ page }) => {
    const repository = 'scenarios/refusal-unsigned';
    const digest = await pushedImage(page.request, OPERATOR, repository, 'kinds', UNAFFECTED);

    await whileInForce(page, RULE, async () => {
      await openedDenialOf(page, repository, digest);
      const main = page.getByRole('main');
      await expect(main).toContainText('It is unsigned.');
      await expect(main).toContainText(`then promote it to ${repository}`);
      await expectAccessible(page, 'a denial of an unsigned image');
    });
  });

  test('names the signer its repository does not trust, and who issued its identity', async ({
    page,
  }) => {
    const repository = 'scenarios/refusal-stranger';
    await trusting(page.request, repository, {
      signers: [{ identity: 'someone-else@specs.example', issuer: SCENARIO_SIGNER.issuer }],
    });
    const digest = await pushedSigned(page.request, OPERATOR, repository, 'kinds', 'signed');

    await whileInForce(page, RULE, async () => {
      await openedDenialOf(page, repository, digest);
      await expect(page.getByRole('main')).toContainText(
        `It is signed only by ${SCENARIO_SIGNER.identity}, identity issued by ${SCENARIO_SIGNER.issuer}`,
      );
      await expectAccessible(page, 'a denial of an image signed by a signer nobody trusts');
    });
  });

  test('says an image is signed only with a key its repository does not trust', async ({
    page,
  }) => {
    const repository = 'scenarios/refusal-untrusted-key';
    await trusting(page.request, repository, { keys: [publicKey('another')] });
    const digest = await pushedImage(page.request, OPERATOR, repository, 'kinds', UNAFFECTED);
    await cosignSignedIn(page.request);
    signedWithKey(repository, digest, 'publisher');

    await whileInForce(page, RULE, async () => {
      await openedDenialOf(page, repository, digest);
      await expect(page.getByRole('main')).toContainText(
        `It is signed only with a key ${repository} does not trust.`,
      );
      await expectAccessible(page, 'a denial of an image signed with a key nobody trusts');
    });
  });

  test('says a key just declared is still being checked, and to retry shortly', async ({
    page,
  }) => {
    const repository = 'scenarios/refusal-checking';
    await trusting(page.request, repository, { keys: [publicKey('another')] });
    const digest = await pushedImage(page.request, OPERATOR, repository, 'kinds', UNAFFECTED);
    await cosignSignedIn(page.request);
    signedWithKey(repository, digest, 'publisher');

    await whileInForce(page, RULE, async () => {
      await whileWorkIsStopped(async () => {
        await trusting(page.request, repository, { keys: [publicKey('publisher')] });
        await openedDenialOf(page, repository, digest);
        const main = page.getByRole('main');
        await expect(main).toContainText(`${repository} has just declared a key`);
        await expect(main).toContainText('Retry shortly.');
        await expectAccessible(page, 'a denial while a key just declared is being checked');
      });
    });
  });

  test('names the algorithm its repository does not accept', async ({ page }) => {
    const repository = 'scenarios/refusal-algorithm';
    await trusting(page.request, repository, {
      signers: [SCENARIO_SIGNER],
      algorithms: ['ed25519'],
    });
    const digest = await pushedSigned(page.request, OPERATOR, repository, 'kinds', 'signed');

    await whileInForce(page, RULE, async () => {
      await openedDenialOf(page, repository, digest);
      await expect(page.getByRole('main')).toContainText(`which ${repository} does not accept.`);
      await expectAccessible(page, 'a denial of an image signed with an algorithm not accepted');
    });
  });
});

test('a refusal for want of provenance says none is attached, and what would clear it', async ({
  page,
}) => {
  const repository = 'scenarios/refusal-provenance';
  await trusting(page.request, repository, { signers: [SCENARIO_SIGNER] });
  const digest = await pushedImage(page.request, OPERATOR, repository, 'kinds', UNAFFECTED);
  const rule = `kind = "provenance_required"
builder = "${SCENARIO_BUILD.builder}"
source = "${SCENARIO_BUILD.source}"`;

  await whileInForce(page, rule, async () => {
    await openedDenialOf(page, repository, digest);
    const main = page.getByRole('main');
    await expect(main).toContainText('No provenance is attached to it.');
    await expect(main).toContainText(`signed by a signer ${repository} trusts`);
    await expectAccessible(page, 'a denial of an image with no provenance');
  });
});

test('a refusal on a licence names the package whose licence could not be determined', async ({
  page,
}) => {
  const repository = 'scenarios/refusal-licence';
  const digest = await pushedImage(page.request, OPERATOR, repository, 'kinds', UNAFFECTED);

  await whileInForce(page, 'kind = "undetermined_licence"', async () => {
    await openedDenialOf(page, repository, digest);
    await expect(page.getByRole('main')).toContainText(
      `Vauban could not determine the licence of pkg:deb/debian/${UNAFFECTED[0]!.name}@1.0`,
    );
    await expectAccessible(page, 'a denial for a licence not determined');
  });
});

test('a refusal of a chart says its components are not known, and what would clear it', async ({
  page,
}) => {
  const repository = 'scenarios/refusal-components';
  const digest = await pushedChart(page.request, OPERATOR, repository, '1.0.0');

  await whileInForce(page, 'kind = "components_known"', async () => {
    await openedDenialOf(page, repository, digest);
    const main = page.getByRole('main');
    await expect(main).toContainText('Vauban does not know its components.');
    await expect(main).toContainText(`signed by a signer ${repository} trusts`);
    await expectAccessible(page, 'a denial of a chart whose components are not known');
  });
});

test('a refusal on age says from when the age is counted', async ({ page }) => {
  const repository = 'scenarios/refusal-age';
  const digest = await pushedImage(page.request, OPERATOR, repository, 'kinds', UNAFFECTED);

  await whileInForce(page, 'kind = "artefact_staleness"\nmaximum_age_days = 0', async () => {
    await openedDenialOf(page, repository, digest);
    await expect(page.getByRole('main')).toContainText(
      new RegExp(
        `It is older than ${repository} allows: its age is counted from \\d{4}-\\d{2}-\\d{2}\\.`,
      ),
    );
    await expectAccessible(page, 'a denial of an image older than allowed');
  });
});

test('a refusal on stale advisories names the advisory set it was judged against', async ({
  page,
}) => {
  const repository = 'scenarios/refusal-advisory-data';
  const digest = await pushedImage(page.request, OPERATOR, repository, 'kinds', UNAFFECTED);

  await whileInForce(page, 'kind = "advisory_data_staleness"\nmaximum_age_hours = 0', async () => {
    await openedDenialOf(page, repository, digest);
    await expect(page.getByRole('main')).toContainText(
      new RegExp(
        `judged against advisory data older than ${repository} allows: advisory set \\d+\\.`,
      ),
    );
    await expectAccessible(page, 'a denial judged against advisory data older than allowed');
  });
});

test.describe('an artefact page before work has read what is attached', () => {
  test('says its signatures and its provenance are not read yet', async ({ page }) => {
    const repository = 'scenarios/refusal-unsigned';

    await whileWorkIsStopped(async () => {
      const digest = await pushedImage(page.request, OPERATOR, repository, 'unread', [
        { name: 'scenarios-kinds-unread', version: `${Date.now()}` },
      ]);
      await provenanceShown(
        page,
        digest,
        'Signatures are not read yet. Nothing is claimed until they are.',
      );
      await expect(page.getByRole('tabpanel')).toContainText(
        'Provenance is not read yet. Nothing is claimed until it is.',
      );
      await expectAccessible(page, 'an artefact whose attachments are not read yet');
    });
  });
});

test('an artefact page says a signature no trusted root vouches for is not verified', async ({
  page,
}) => {
  const repository = 'scenarios/refusal-stranger';
  const digest = await pushedSigned(
    page.request,
    OPERATOR,
    repository,
    'kinds-stranger',
    'signed-by-a-stranger',
  );

  await provenanceShown(page, digest, 'Not verified:');
  await expectAccessible(page, 'an artefact whose signature is not verified');
});
