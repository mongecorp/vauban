import { APIRequestContext, APIResponse, expect, Playwright } from '@playwright/test';
import { createHmac, randomBytes } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import type { components } from '../../contract/ts/api';

type Affordance = components['schemas']['Affordance'];
type IssuedInvitationView = components['schemas']['IssuedInvitationView'];
type IssuedRecoveryCodesView = components['schemas']['IssuedRecoveryCodesView'];
type SecondFactorPolicyView = components['schemas']['SecondFactorPolicyView'];
type SecondFactorsView = components['schemas']['SecondFactorsView'];
type TotpEnrolmentView = components['schemas']['TotpEnrolmentView'];

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const TIME_STEP_SECONDS = 30;

function fromBase32(secret: string): Buffer {
  const bits = [...secret.replace(/=+$/, '').toUpperCase()]
    .map((character) => BASE32.indexOf(character).toString(2).padStart(5, '0'))
    .join('');
  const bytes = bits.match(/.{8}/g) ?? [];
  return Buffer.from(bytes.map((byte) => parseInt(byte, 2)));
}

/** The RFC 6238 code a secret shows, as many time steps from now as asked. */
export function totpCode(secret: string, stepsFromNow = 0): string {
  const step = Math.floor(Date.now() / 1000 / TIME_STEP_SECONDS) + stepsFromNow;
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', fromBase32(secret)).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const truncated = digest.readUInt32BE(offset) & 0x7fffffff;
  return (truncated % 1_000_000).toString().padStart(6, '0');
}

/** A caller of the API holding one session cookie, as a browser would. */
export class Caller {
  private constructor(
    private readonly request: APIRequestContext,
    private readonly origin: string,
    private cookie: string,
  ) {}

  static async at(playwright: Playwright, baseURL: string): Promise<Caller> {
    return new Caller(
      await playwright.request.newContext({ baseURL }),
      new URL(baseURL).origin,
      '',
    );
  }

  /** A caller holding again the session `keepAt` kept at `path`. */
  static async resumed(playwright: Playwright, baseURL: string, path: string): Promise<Caller> {
    const cookie = await readFile(path, 'utf8');
    return new Caller(
      await playwright.request.newContext({ baseURL }),
      new URL(baseURL).origin,
      cookie,
    );
  }

  /** Keeps the session's cookie at `path`, for another test file to resume. */
  async keepAt(path: string): Promise<void> {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, this.cookie, { mode: 0o600 });
  }

  async follow(offered: Affordance, body?: object): Promise<APIResponse> {
    return this.send(offered.method, offered.href, body);
  }

  async send(method: string, url: string, body?: object): Promise<APIResponse> {
    const response = await this.request.fetch(url, {
      method,
      data: body,
      headers: { Origin: this.origin, Cookie: this.cookie },
    });
    const set = response.headers()['set-cookie'];
    if (set) {
      this.cookie = set.split(';')[0];
    }
    return response;
  }

  async signIn(name: string, password: string): Promise<APIResponse> {
    return this.send('POST', '/api/session', { name, password });
  }

  async dispose(): Promise<void> {
    await this.request.dispose();
  }
}

/** A local principal of the journey's own, who holds no second factor yet. */
export interface Principal {
  readonly name: string;
  readonly password: string;
}

/** A principal holding a TOTP factor and its recovery codes. */
export interface PrincipalWithTotp extends Principal {
  readonly secret: string;
  readonly recoveryCodes: string[];
}

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const OPERATOR_PASSWORD = process.env['VAUBAN_BOOTSTRAP_PASSWORD'] ?? '';

/** The bootstrap principal, signed in through the API. */
export async function operator(playwright: Playwright, baseURL: string): Promise<Caller> {
  const caller = await Caller.at(playwright, baseURL);
  expect((await caller.signIn(OPERATOR, OPERATOR_PASSWORD)).status()).toBe(201);
  return caller;
}

/** Proves the operator's resumed session afresh with its password, as a gated change asks. */
export async function proveOperator(caller: Caller): Promise<void> {
  const proven = await caller.send('POST', '/api/session/proof', { password: OPERATOR_PASSWORD });
  expect(proven.status()).toBe(204);
}

/** Invites a principal of the journey's own and joins as it; the answer is the joined session's. */
export async function invited(
  playwright: Playwright,
  baseURL: string,
  inviter: Caller,
): Promise<{ principal: Principal; joined: APIResponse; caller: Caller }> {
  const principal = {
    name: `journey-${randomBytes(4).toString('hex')}`,
    password: `walks-the-second-step-${randomBytes(8).toString('hex')}`,
  };
  const invitation = await inviter.send('POST', '/api/invitations', { name: principal.name });
  expect(invitation.status()).toBe(201);
  const { secret, accept } = (await invitation.json()) as IssuedInvitationView;

  const caller = await Caller.at(playwright, baseURL);
  const joined = await caller.follow(accept, { secret, password: principal.password });
  return { principal, joined, caller };
}

/** Follows the install's second-factor policy as the operator, to require a factor or not. */
export async function requireSecondFactors(caller: Caller, isRequired: boolean): Promise<void> {
  const policy = (await (
    await caller.send('GET', '/api/second-factor-policy')
  ).json()) as SecondFactorPolicyView;
  expect((await caller.follow(policy.change, { isRequired })).status()).toBe(204);
}

/** A principal of the journey's own with a TOTP factor confirmed and ten recovery codes. */
export async function principalWithTotp(
  playwright: Playwright,
  baseURL: string,
): Promise<PrincipalWithTotp> {
  const inviter = await operator(playwright, baseURL);
  const { principal, joined, caller } = await invited(playwright, baseURL, inviter);
  await inviter.dispose();
  expect(joined.status()).toBe(201);
  const factors = (await (
    await caller.send('GET', '/api/second-factors')
  ).json()) as SecondFactorsView;

  const issued = await caller.follow(factors.issueRecoveryCodes);
  expect(issued.status()).toBe(201);
  const { codes } = (await issued.json()) as IssuedRecoveryCodesView;

  const begun = await caller.follow(factors.enrolTotp);
  expect(begun.status()).toBe(201);
  const enrolment = (await begun.json()) as TotpEnrolmentView;
  const confirmed = await caller.follow(enrolment.confirm, { code: totpCode(enrolment.secret) });
  expect(confirmed.status()).toBe(204);

  await caller.send('DELETE', '/api/session');
  await caller.dispose();
  return { ...principal, secret: enrolment.secret, recoveryCodes: codes };
}
