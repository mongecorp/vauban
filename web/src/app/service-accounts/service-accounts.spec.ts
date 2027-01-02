import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ApiHome } from '@core/api-home/api-home';
import { ServiceAccounts } from './service-accounts';
import { expectFocusedAndBusy, pressWhileBusy } from '@shared/sending.testing';
import { dismissToasts, toasted } from '@core/toasts/toasts.testing';

const ACCOUNTS = { method: 'GET', href: '/offered/service-accounts' };
const CREATE = { method: 'POST', href: '/offered/service-accounts/new' };
const PROVE_WITH_PASSWORD = { method: 'POST', href: '/offered/session-proof' };

function account(name: string) {
  return {
    name,
    isDeclared: false,
    affordances: {
      tokens: { method: 'GET', href: `/offered/${name}/tokens` },
      mintToken: { method: 'POST', href: `/offered/${name}/tokens/new` },
    },
  };
}

const PIPELINE = {
  id: '0190c8f0-0000-7000-8000-0000000000d1',
  name: 'release-pipeline',
  kind: 'service',
  scope: [{ repository: 'released/api', action: 'read' }],
  expiresAt: '2099-03-23T09:30:00Z',
  revokedAt: null,
  isDeclared: false,
  affordances: { revoke: { method: 'DELETE', href: '/offered/ci-releases/tokens/d1' } },
};

const NIGHTLY = {
  ...PIPELINE,
  id: '0190c8f0-0000-7000-8000-0000000000d2',
  name: 'nightly',
  scope: null,
};

const GRANTED = [
  {
    repository: 'released/api',
    actions: ['read'],
    ecosystem: 'oci',
    kind: 'local',
    clientUrl: null,
  },
];

const NONE_HELD = { tokens: [], reachable: [] };
const HELD = { tokens: [PIPELINE, NIGHTLY], reachable: GRANTED };

const ISSUED = {
  token: { ...NIGHTLY, id: '0190c8f0-0000-7000-8000-0000000000d3', name: 'deploys' },
  secret: 'vbt_3q2l7Vx9mZJ0aQh8sYw1kR5nT6uE4oPd',
};

const OK = { status: 200, statusText: 'OK' };
const CREATED = { status: 201, statusText: 'Created' };
const NO_CONTENT = { status: 204, statusText: 'No Content' };
const FORBIDDEN = { status: 403, statusText: 'Forbidden' };
const CONFLICT = { status: 409, statusText: 'Conflict' };

describe('ServiceAccounts', () => {
  let server: HttpTestingController;

  async function home(affordances: object) {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances });
    await loading;
  }

  beforeEach(() => dismissToasts());

  afterEach(() => server.verify());

  function rendered() {
    const fixture = TestBed.createComponent(ServiceAccounts);
    fixture.detectChanges();
    return fixture;
  }

  async function settled(fixture: ComponentFixture<ServiceAccounts>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  /** Answers the accounts' list, then each account's tokens. */
  async function read(
    fixture: ComponentFixture<ServiceAccounts>,
    held: Readonly<Record<string, object>>,
  ) {
    answer(ACCOUNTS, {
      serviceAccounts: Object.keys(held).map(account),
      outOfUse: [],
      affordances: { create: CREATE },
    });
    await settled(fixture);
    await readTokens(fixture, held);
  }

  async function readTokens(
    fixture: ComponentFixture<ServiceAccounts>,
    held: Readonly<Record<string, object>>,
  ) {
    Object.entries(held).forEach(([name, tokens]) =>
      answer(account(name).affordances.tokens, tokens),
    );
    await settled(fixture);
  }

  async function opened(held: Readonly<Record<string, object>>) {
    await home({ serviceAccounts: ACCOUNTS });
    const fixture = rendered();
    await read(fixture, held);
    return fixture;
  }

  function answer(
    { method, href }: { method: string; href: string },
    body: object | null,
    status = OK,
  ) {
    const sent = server.expectOne({ method, url: href });
    sent.flush(body, status);
    return sent.request.body as unknown;
  }

  function text(fixture: ComponentFixture<ServiceAccounts>) {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  /** What is said of the account and its tokens. */
  function said(name: string) {
    const held = Array.from(document.querySelectorAll('tbody')).find((body) =>
      body.querySelector('th[scope="rowgroup"]')?.textContent?.trim().startsWith(name),
    );
    return (held?.textContent ?? '').replace(/\s+/g, ' ');
  }

  function control(name: string) {
    return Array.from(document.querySelectorAll<HTMLButtonElement>('button')).find(
      (button) => button.getAttribute('aria-label') === name || button.textContent?.trim() === name,
    );
  }

  function field(label: string) {
    const labelled = Array.from(document.querySelectorAll('label')).find(
      (candidate) => candidate.textContent?.trim() === label,
    );
    return document.getElementById(labelled!.htmlFor) as HTMLInputElement;
  }

  function type(label: string, value: string) {
    field(label).value = value;
    field(label).dispatchEvent(new Event('input'));
  }

  async function press(fixture: ComponentFixture<ServiceAccounts>, name: string) {
    control(name)!.click();
    await settled(fixture);
  }

  it('lists each account with its tokens and what each reaches', async () => {
    const fixture = await opened({ 'ci-releases': HELD, scanner: NONE_HELD });

    expect(text(fixture)).toMatch(/read on released\/api ?2099-03-23/);
    expect(text(fixture)).toContain('everything ci-releases is granted');
    expect(text(fixture)).toContain('No token yet.');
  });

  it('names the account once over its tokens, each on a row of its own', async () => {
    await opened({ 'ci-releases': HELD });

    const named = document.querySelectorAll('tbody th[scope="rowgroup"]');
    expect(named).toHaveLength(1);
    expect(named[0].getAttribute('rowspan')).toBe('2');
    expect(document.querySelectorAll('tr[vbTokenRow]')).toHaveLength(2);
  });

  it('keeps to one line what a token narrowed to many repositories reaches, until asked', async () => {
    const scope = ['a', 'b', 'c'].map((name) => ({
      repository: `released/${name}`,
      action: 'read',
    }));
    const fixture = await opened({ 'ci-releases': { ...HELD, tokens: [{ ...PIPELINE, scope }] } });
    expect(said('ci-releases')).toContain('read on released/a and 2 more');

    await press(fixture, 'and 2 more');

    expect(said('ci-releases')).toMatch(
      /read on released\/a ?read on released\/b ?read on released\/c/,
    );
  });

  it('says which accounts the access declaration lists, and not of one created by hand', async () => {
    await home({ serviceAccounts: ACCOUNTS });
    const fixture = rendered();
    answer(ACCOUNTS, {
      serviceAccounts: [{ ...account('cluster'), isDeclared: true }, account('by-hand')],
      outOfUse: [],
      affordances: { create: CREATE },
    });
    await settled(fixture);
    await readTokens(fixture, { cluster: NONE_HELD, 'by-hand': NONE_HELD });

    expect(['cluster', 'by-hand'].map((name) => said(name))).toEqual([
      expect.stringContaining('in the access declaration'),
      expect.not.stringContaining('access declaration'),
    ]);
  });

  it('says an account is out of use once no longer listed, and offers it no token', async () => {
    await home({ serviceAccounts: ACCOUNTS });
    const fixture = rendered();
    answer(ACCOUNTS, {
      serviceAccounts: [],
      outOfUse: ['cluster'],
      affordances: { create: CREATE },
    });
    await settled(fixture);

    expect(said('cluster')).toContain('The access declaration no longer lists it');
    expect(control('Issue a token to cluster')).toBeUndefined();
  });

  it('says what a service account is for when there is none', async () => {
    const fixture = await opened({});

    expect(text(fixture)).toContain(
      'No service account yet. A pipeline that pulls or pushes gets one here, with a token of its own.',
    );
  });

  it('creates an account as offered, then lists it', async () => {
    const fixture = await opened({});

    await press(fixture, 'Create a service account');
    type('Name (required)', 'scanner');
    await press(fixture, 'Create service account');
    const asked = answer(CREATE, null, CREATED);
    await settled(fixture);
    await read(fixture, { scanner: NONE_HELD });

    expect(asked).toEqual({ name: 'scanner' });
    expect(toasted()).toEqual(['success: The service account scanner is created.']);
    expect(control('Issue a token to scanner')).toBeDefined();
    expect(control('Create service account')).toBeUndefined();
  });

  it('keeps the focus on a busy button while creating an account, and sends nothing more when pressed again', async () => {
    const fixture = await opened({});
    await press(fixture, 'Create a service account');
    type('Name (required)', 'scanner');
    const sending = control('Create service account')!;
    sending.focus();

    sending.click();
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne({ method: CREATE.method, url: CREATE.href });
    expectFocusedAndBusy(sending);
  });

  it('keeps a refused name as typed, with the server’s words as its description', async () => {
    const fixture = await opened({});

    await press(fixture, 'Create a service account');
    type('Name (required)', 'alex');
    await press(fixture, 'Create service account');
    answer(
      CREATE,
      { type: 'urn:vauban:problem:name-taken', detail: 'That name is taken.', status: 409 },
      CONFLICT,
    );
    await settled(fixture);

    const name = field('Name (required)');
    expect(name.value).toBe('alex');
    expect(name.getAttribute('aria-describedby')).toContain('service-account-name-refusal');
    expect(document.getElementById('service-account-name-refusal')?.textContent).toContain(
      'That name is taken.',
    );
  });

  it('asks for a fresh proof when the server does, then creates the account', async () => {
    const fixture = await opened({});

    await press(fixture, 'Create a service account');
    type('Name (required)', 'scanner');
    await press(fixture, 'Create service account');
    answer(
      CREATE,
      {
        type: 'urn:vauban:problem:second-factor-proof-required',
        detail: 'Type your password to confirm this change.',
        status: 403,
        affordances: { proveWithPassword: PROVE_WITH_PASSWORD },
      },
      FORBIDDEN,
    );
    await settled(fixture);
    expect(Array.from(document.querySelectorAll('[role="dialog"]')).at(-1)?.textContent).toContain(
      'To create the service account scanner.',
    );
    type('Your password (required)', 'correct horse battery staple');
    await press(fixture, 'Confirm');
    answer(PROVE_WITH_PASSWORD, null, NO_CONTENT);
    await settled(fixture);
    answer(CREATE, null, CREATED);
    await settled(fixture);
    await read(fixture, { scanner: NONE_HELD });

    expect(control('Issue a token to scanner')).toBeDefined();
  });

  it('issues a token narrowed to what the account is granted, and shows it once', async () => {
    const fixture = await opened({ 'ci-releases': HELD });

    await press(fixture, 'Issue a token to ci-releases');
    type('Token name (required)', 'deploys');
    field('read on released/api').click();
    await press(fixture, 'Issue token');
    const asked = answer(account('ci-releases').affordances.mintToken, ISSUED, CREATED);
    await settled(fixture);
    await readTokens(fixture, { 'ci-releases': HELD });

    expect(asked).toEqual({
      name: 'deploys',
      expiresInDays: 90,
      scope: [{ repository: 'released/api', action: 'read' }],
    });
    expect(text(fixture)).toContain('ci-releases / deploys — shown once, here, now');
    expect(text(fixture)).toContain(ISSUED.secret);
    expect(control('Copy the token deploys')).toBeDefined();
    expect(control('Issue token')).toBeUndefined();
  });

  it('keeps the focus on a busy button while issuing a token, and sends nothing more when pressed again', async () => {
    const fixture = await opened({ 'ci-releases': HELD });
    await press(fixture, 'Issue a token to ci-releases');
    type('Token name (required)', 'deploys');
    const sending = control('Issue token')!;
    sending.focus();

    sending.click();
    await settled(fixture);
    sending.click();
    await settled(fixture);

    const { method, href } = account('ci-releases').affordances.mintToken;
    server.expectOne({ method, url: href });
    expectFocusedAndBusy(sending);
  });

  it('asks before leaving while an issued token is on screen', async () => {
    const fixture = await opened({ 'ci-releases': HELD });
    expect(fixture.componentInstance.leavingQuestion()).toBeUndefined();

    await press(fixture, 'Issue a token to ci-releases');
    type('Token name (required)', 'deploys');
    await press(fixture, 'Issue token');
    answer(account('ci-releases').affordances.mintToken, ISSUED, CREATED);
    await settled(fixture);
    await readTokens(fixture, { 'ci-releases': HELD });

    expect(fixture.componentInstance.leavingQuestion()).toBe(
      'Leave? The token deploys of ci-releases is shown only here, and leaving loses it.',
    );
  });

  it('says a token would reach nothing where the account is granted nothing', async () => {
    const fixture = await opened({ scanner: NONE_HELD });

    await press(fixture, 'Issue a token to scanner');

    expect(document.querySelector('[role="dialog"]')?.textContent?.replace(/\s+/g, ' ')).toContain(
      'scanner is granted nothing yet, so a token would reach nothing.',
    );
    expect(document.querySelector('[role="dialog"]')?.textContent).not.toContain('Narrow it to');
  });

  it('puts focus back on the account’s button when the form is cancelled', async () => {
    const fixture = await opened({ 'ci-releases': HELD, scanner: NONE_HELD });
    await press(fixture, 'Issue a token to scanner');

    await press(fixture, 'Cancel');

    expect(document.activeElement).toBe(control('Issue a token to scanner'));
  });

  it('puts focus on what is said of the token once it is issued', async () => {
    const fixture = await opened({ 'ci-releases': HELD });
    await press(fixture, 'Issue a token to ci-releases');
    type('Token name (required)', 'deploys');

    await press(fixture, 'Issue token');
    answer(account('ci-releases').affordances.mintToken, ISSUED, CREATED);
    await settled(fixture);
    await readTokens(fixture, { 'ci-releases': HELD });

    expect(document.activeElement?.textContent?.trim()).toBe(
      'ci-releases / deploys — shown once, here, now',
    );
  });

  function granted(ecosystem: string) {
    return {
      ...NONE_HELD,
      reachable: [{ ...GRANTED[0], actions: ['read', 'write'], ecosystem }],
    };
  }

  it('says a push of an image also needs read while write alone is ticked on its repository', async () => {
    const fixture = await opened({ 'ci-releases': granted('oci') });
    await press(fixture, 'Issue a token to ci-releases');
    const status = document.querySelector('fieldset [role="status"]');
    expect(status?.textContent?.trim()).toBe('');

    field('write on released/api').click();
    await settled(fixture);
    expect(status?.textContent?.trim()).toBe('docker push also needs read on this repository.');

    field('read on released/api').click();
    await settled(fixture);
    expect(status?.textContent).not.toContain('also needs read');
  });

  it('says that a push also needs read with the box it is about', async () => {
    const fixture = await opened({ 'ci-releases': granted('oci') });
    await press(fixture, 'Issue a token to ci-releases');

    field('write on released/api').click();
    await settled(fixture);

    const described = field('write on released/api').getAttribute('aria-describedby');
    expect(document.getElementById(described ?? '')?.textContent?.trim()).toBe(
      'docker push also needs read on this repository.',
    );
  });

  it('says nothing of docker push where write alone is ticked on another ecosystem’s repository', async () => {
    const fixture = await opened({ 'ci-releases': granted('npm') });
    await press(fixture, 'Issue a token to ci-releases');

    field('write on released/api').click();
    await settled(fixture);

    expect(document.querySelector('[role="dialog"]')?.textContent).not.toContain('docker push');
  });

  it('says a token’s name already taken by its field, which is invalid and holds the focus', async () => {
    const fixture = await opened({ 'ci-releases': HELD });

    await press(fixture, 'Issue a token to ci-releases');
    type('Token name (required)', 'nightly');
    await press(fixture, 'Issue token');
    answer(
      account('ci-releases').affordances.mintToken,
      {
        type: 'urn:vauban:problem:token-name-taken',
        detail: 'A token of that name is already held, or was.',
        status: 409,
      },
      CONFLICT,
    );
    await settled(fixture);

    const name = field('Token name (required)');
    expect(name.getAttribute('aria-invalid')).toBe('true');
    expect(
      document.getElementById(name.getAttribute('aria-describedby') ?? '')?.textContent,
    ).toContain('A token of that name is already held, or was.');
    expect(document.activeElement).toBe(name);
    expect(control('Copy error code')).toBeUndefined();
  });

  it('shows a refusal that is not about the token’s name in its form, with its error code', async () => {
    const fixture = await opened({ 'ci-releases': HELD });

    await press(fixture, 'Issue a token to ci-releases');
    type('Token name (required)', 'nightly');
    await press(fixture, 'Issue token');
    answer(
      account('ci-releases').affordances.mintToken,
      {
        type: 'urn:vauban:problem:token-expiry-too-long',
        detail: 'A token expires within a year.',
        status: 422,
      },
      CONFLICT,
    );
    await settled(fixture);

    expect(document.querySelector('form [role="alert"]')?.textContent).toContain(
      'A token expires within a year.',
    );
    expect(control('Copy error code')).toBeDefined();
    expect(field('Token name (required)').getAttribute('aria-invalid')).not.toBe('true');
  });

  it('says which token is declared and when it ends, and not of one issued by hand', async () => {
    const declared = { ...NIGHTLY, name: 'declared-1', isDeclared: true };
    await opened({ 'ci-releases': { ...HELD, tokens: [declared, PIPELINE] } });

    expect(
      Array.from(document.querySelectorAll('tr[vbTokenRow]'), ({ textContent }) =>
        textContent?.replace(/\s+/g, ' '),
      ),
    ).toEqual([
      expect.stringMatching(/from the declared Secret.*2099-03-23/),
      expect.not.stringContaining('Secret'),
    ]);
  });

  it.each([
    [
      'the next upgrade fails unless its Secret holds a new one, of a declared token',
      { ...NIGHTLY, isDeclared: true },
      'Anything still using it is refused from its next request. The access declaration takes it from a Secret: put a new token in that Secret, or the next upgrade fails.',
    ],
    [
      'only that it is refused, of one issued by hand',
      NIGHTLY,
      'Anything still using it is refused from its next request.',
    ],
  ])('warns before revoking: %s', async (_, token, consequence) => {
    const fixture = await opened({ 'ci-releases': { ...HELD, tokens: [token] } });

    await press(fixture, 'Revoke nightly…');

    expect(document.querySelector('[role="dialog"] p')?.textContent?.trim()).toBe(consequence);
  });

  it('revokes a token as offered, and says so over the page', async () => {
    const fixture = await opened({ 'ci-releases': HELD });

    await press(fixture, 'Revoke release-pipeline…');
    await press(fixture, 'Revoke');
    answer(PIPELINE.affordances.revoke, null, NO_CONTENT);
    await settled(fixture);
    await readTokens(fixture, {
      'ci-releases': {
        ...HELD,
        tokens: [
          { ...PIPELINE, revokedAt: '2026-12-23T10:00:00Z', affordances: { revoke: null } },
          NIGHTLY,
        ],
      },
    });

    expect(text(fixture)).toMatch(/revoked 2026-12-23 ?kept for audit/);
    expect(toasted()).toEqual(['success: The token release-pipeline is revoked.']);
  });

  it('says on a token’s Revoke… that its revocation waits, and asks nothing again meanwhile', async () => {
    const fixture = await opened({ 'ci-releases': HELD });

    await press(fixture, 'Revoke release-pipeline…');
    await press(fixture, 'Revoke');
    pressWhileBusy(
      document.querySelector<HTMLButtonElement>('[aria-label="Revoke release-pipeline…"]')!,
    );
    await settled(fixture);

    expect(document.querySelector('[role="dialog"]')).toBeNull();
    answer(PIPELINE.affordances.revoke, { detail: 'Not now.' }, FORBIDDEN);
    await settled(fixture);
  });

  it('says over the page why a token could not be revoked', async () => {
    const fixture = await opened({ 'ci-releases': HELD });

    await press(fixture, 'Revoke release-pipeline…');
    await press(fixture, 'Revoke');
    answer(
      PIPELINE.affordances.revoke,
      { type: 'about:blank', detail: 'Only an install administrator may do this.', status: 403 },
      FORBIDDEN,
    );
    await settled(fixture);

    expect(toasted()).toEqual([
      'error: Could not revoke the token release-pipeline. Only an install administrator may do this.',
    ]);
  });

  it('says there is nothing to administer, and asks nothing, when the home offers none', async () => {
    await home({});
    const fixture = rendered();
    await settled(fixture);

    expect(text(fixture)).toContain('There are no service accounts for you to administer.');
  });

  it('shows the server’s refusal to list the accounts', async () => {
    await home({ serviceAccounts: ACCOUNTS });
    const fixture = rendered();
    answer(
      ACCOUNTS,
      {
        type: 'urn:vauban:problem:not-install-administrator',
        detail: 'Only an install administrator may do this.',
        status: 403,
      },
      FORBIDDEN,
    );
    await settled(fixture);

    expect(text(fixture)).toContain('Only an install administrator may do this.');
  });

  it('says the accounts cannot be read for now when the server gives no reason', async () => {
    await home({ serviceAccounts: ACCOUNTS });
    const fixture = rendered();
    answer(ACCOUNTS, null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect(text(fixture)).toContain(
      'The service accounts cannot be read for now. Try again in a moment.',
    );
  });
});
