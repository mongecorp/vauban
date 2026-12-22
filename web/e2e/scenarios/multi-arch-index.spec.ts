import { execFileSync, spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const REGISTRY = new URL(process.env['VAUBAN_URL'] ?? '').host;
/** A repository that enforces policy from the moment it is declared. */
const ENFORCED = 'scenarios/multi-arch';
/** How long `work` lags behind the pushes: longer than a pull is refused at once, shorter than it may wait. */
const WORK_LAG_MS = 5_000;
const DOCKER = { ...process.env, DOCKER_CONFIG: mkdtempSync(join(tmpdir(), 'scenarios-docker-')) };

/** Runs docker with `args`, as a person at a terminal would, and fails on a non-zero exit. */
function docker(args: string[], input?: string): void {
  execFileSync('docker', args, { input, env: DOCKER, stdio: ['pipe', 'inherit', 'inherit'] });
}

/** Starts docker with `args` and answers its exit code once it ends. */
function dockerStarted(args: string[]): Promise<number | null> {
  return new Promise((resolve) => {
    spawn('docker', args, { env: DOCKER, stdio: 'inherit' }).on('exit', resolve);
  });
}

async function signedIn(page: Page): Promise<string> {
  await page.goto('/login');
  await signInAsOperator(page);
  await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
  applyDeclaration(`${ENFORCED};read=${OPERATOR};write=${OPERATOR};enforce`);
  const created = await page.request.post('/api/tokens', {
    headers: { 'sec-fetch-site': 'same-origin' },
    data: { name: `multi-arch-${Date.now()}`, expiresInDays: 1 },
  });
  expect(created.status(), await created.text()).toBe(201);
  return ((await created.json()) as { secret: string }).secret;
}

/** Builds `image` for `platform`: a Debian 12 root holding one package no advisory affects. */
function built(image: string, platform: string): void {
  const context = mkdtempSync(join(tmpdir(), 'scenarios-multi-arch-'));
  mkdirSync(join(context, 'etc'));
  mkdirSync(join(context, 'var/lib/dpkg'), { recursive: true });
  writeFileSync(join(context, 'etc/os-release'), 'ID=debian\nVERSION_ID="12"\n');
  writeFileSync(join(context, 'etc/scenarios-marker'), image);
  writeFileSync(
    join(context, 'var/lib/dpkg/status'),
    'Package: scenarios-clean-lib\nStatus: install ok installed\nVersion: 1.0\n',
  );
  writeFileSync(join(context, 'Dockerfile'), 'FROM scratch\nCOPY etc /etc\nCOPY var /var\n');
  docker(['build', '--quiet', '--platform', platform, '--tag', image, context]);
}

test('a multi-arch tag is assembled from its per-arch pushes on the first attempt, where policy is enforced', async ({
  page,
}) => {
  test.setTimeout(180_000);
  const secret = await signedIn(page);
  docker(['login', REGISTRY, '--username', OPERATOR, '--password-stdin'], secret);
  const stamp = Date.now();
  const amd64 = `${REGISTRY}/${ENFORCED}:amd64-${stamp}`;
  const arm64 = `${REGISTRY}/${ENFORCED}:arm64-${stamp}`;
  const multi = `${REGISTRY}/${ENFORCED}:${stamp}`;
  built(amd64, 'linux/amd64');
  built(arm64, 'linux/arm64');

  execFileSync('docker', ['pause', 'scenarios-work']);
  let assembled: Promise<number | null>;
  try {
    docker(['push', '--quiet', amd64]);
    docker(['push', '--quiet', arm64]);
    assembled = dockerStarted(['buildx', 'imagetools', 'create', '--tag', multi, amd64, arm64]);
    await new Promise((resolve) => setTimeout(resolve, WORK_LAG_MS));
  } finally {
    execFileSync('docker', ['unpause', 'scenarios-work']);
  }

  expect(await assembled).toBe(0);
  docker(['image', 'rm', amd64, arm64]);
  docker(['pull', '--quiet', multi]);
});
