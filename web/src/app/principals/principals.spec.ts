import { Clipboard } from '@angular/cdk/clipboard';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ApiHome } from '@core/api-home/api-home';
import { PASSKEYS } from '@core/passkeys/passkeys';
import { Principals } from './principals';

const INVITATIONS = { method: 'GET', href: '/api/invitations' };
const INVITE = { method: 'POST', href: '/api/invitations' };
const SIGN_UP_REQUESTS = { method: 'GET', href: '/api/sign-up-requests' };
const SWITCH = { method: 'PUT', href: '/api/sign-up' };
const POLICY = { method: 'GET', href: '/api/second-factor-policy' };
const CHANGE_POLICY = { method: 'PUT', href: '/api/second-factor-policy' };
const PRINCIPALS = { method: 'GET', href: '/api/principals' };
const PROVE_WITH_CODE = { method: 'POST', href: '/api/session/proof' };
const RESETS = { method: 'GET', href: '/api/password-resets' };
const ISSUE_RESET = { method: 'POST', href: '/api/password-resets' };

const HOME = {
  affordances: {
    invitations: INVITATIONS,
    passwordResets: RESETS,
    principals: PRINCIPALS,
    secondFactorPolicy: POLICY,
    signUpRequests: SIGN_UP_REQUESTS,
  },
};

const SAM = {
  name: 'sam',
  expiresAt: 1_796_000_000,
  withdraw: { method: 'DELETE', href: '/api/invitations/sam' },
};

const ROBIN = {
  name: 'robin',
  requestedAt: 1_795_000_000,
  approve: { method: 'POST', href: '/api/sign-up-requests/robin/approval' },
  decline: { method: 'DELETE', href: '/api/sign-up-requests/robin' },
};

const JORDAN = {
  name: 'jordan',
  kind: 'person',
  affordances: {
    resetFactors: { method: 'DELETE', href: '/api/principals/jordan/second-factors' },
    issueResetLink: ISSUE_RESET,
  },
};

const WAITING_RESET = {
  name: 'jordan',
  expiresAt: 1_796_000_000,
  withdraw: { method: 'DELETE', href: '/api/password-resets/jordan' },
};

const ISSUED_RESET = {
  name: 'jordan',
  secret: 'Rq7z-secret',
  link: 'https://vauban.example/reset#Rq7z-secret',
  expiresAt: 1_796_000_000,
};

const CI = { name: 'ci', kind: 'service', affordances: {} };

const ISSUED = {
  name: 'alex',
  secret: 'Xk2q-secret',
  link: 'https://vauban.example/join#Xk2q-secret',
  expiresAt: 1_796_000_000,
  accept: { method: 'POST', href: '/api/invitation-acceptances' },
};

const PROOF_REQUIRED = {
  type: 'urn:vauban:problem:second-factor-proof-required',
  detail: 'Prove it is you again to do this.',
  status: 403,
  affordances: { proveWithTotp: PROVE_WITH_CODE },
};

const OK = { status: 200, statusText: 'OK' };
const CREATED = { status: 201, statusText: 'Created' };
const NO_CONTENT = { status: 204, statusText: 'No Content' };
const FORBIDDEN = { status: 403, statusText: 'Forbidden' };

describe('Principals', () => {
  let server: HttpTestingController;
  let clipboard: { copy: ReturnType<typeof vi.fn> };

  async function served(home: object = HOME) {
    clipboard = { copy: vi.fn().mockReturnValue(true) };
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: Clipboard, useValue: clipboard },
        { provide: PASSKEYS, useValue: { get: vi.fn(), create: vi.fn() } },
      ],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(home);
    await loading;
  }

  afterEach(() => server.verify());

  /** Answers the one request to an affordance or a URL. */
  function answer(
    match: { method: string; url?: string; href?: string },
    body: object | null,
    status = OK,
  ) {
    const request = server.expectOne({ method: match.method, url: match.url ?? match.href! });
    request.flush(body, status);
    return request.request.body;
  }

  /** Opens the screen and answers its four reads. */
  async function opened(
    reads: {
      invitations?: object;
      signUp?: object;
      policy?: object;
      principals?: object;
      resets?: object;
    } = {},
  ) {
    const fixture = TestBed.createComponent(Principals);
    fixture.detectChanges();
    answer(INVITATIONS, reads.invitations ?? { invitations: [SAM], invite: INVITE });
    answer(SIGN_UP_REQUESTS, reads.signUp ?? { isOpen: false, requests: [ROBIN], switch: SWITCH });
    answer(POLICY, reads.policy ?? { isRequired: false, change: CHANGE_POLICY });
    answer(RESETS, reads.resets ?? { resetLinks: [], issue: ISSUE_RESET });
    answer(PRINCIPALS, reads.principals ?? { principals: [CI, JORDAN] });
    await settled(fixture);
    return fixture;
  }

  async function settled(fixture: ComponentFixture<Principals>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  function text(fixture: ComponentFixture<Principals>) {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  function control(name: string) {
    return Array.from(document.querySelectorAll<HTMLButtonElement>('button')).find(
      (button) => button.getAttribute('aria-label') === name || button.textContent?.trim() === name,
    );
  }

  function type(label: string, value: string) {
    const labelled = Array.from(document.querySelectorAll('label')).find(
      (candidate) => candidate.textContent?.trim() === label,
    );
    const field = document.getElementById(labelled!.htmlFor) as HTMLInputElement;
    field.value = value;
    field.dispatchEvent(new Event('input'));
  }

  it('invites a person and shows the link that opens the invitation, once, to copy', async () => {
    await served();
    const fixture = await opened();

    type('Name of the person to invite', 'alex');
    control('Invite')!.click();
    await settled(fixture);
    const sent = answer({ method: 'POST', url: INVITE.href }, ISSUED, CREATED);
    await settled(fixture);
    answer(INVITATIONS, { invitations: [SAM, { ...SAM, name: 'alex' }], invite: INVITE });
    await settled(fixture);
    control('Copy the invitation link for alex')!.click();

    expect(sent).toEqual({ name: 'alex' });
    expect(text(fixture)).toContain(ISSUED.link);
    expect(clipboard.copy).toHaveBeenCalledWith(ISSUED.link);
  });

  /** Issues a reset link for jordan and answers until it is on screen. */
  async function resetIssued(fixture: ComponentFixture<Principals>) {
    control('Issue a password reset link for jordan')!.click();
    await settled(fixture);
    const sent = answer({ method: 'POST', url: ISSUE_RESET.href }, ISSUED_RESET, CREATED);
    await settled(fixture);
    answer(RESETS, { resetLinks: [WAITING_RESET], issue: ISSUE_RESET });
    await settled(fixture);
    return sent;
  }

  it('issues a reset link for a person who signs in with a password, shown once, to copy', async () => {
    await served();
    const fixture = await opened();

    const sent = await resetIssued(fixture);
    control('Copy the reset link for jordan')!.click();

    expect(sent).toEqual({ name: 'jordan' });
    expect(text(fixture)).toContain('The reset link for jordan — shown once, here, now');
    expect(clipboard.copy).toHaveBeenCalledWith(ISSUED_RESET.link);
  });

  it('says what a reset link does and until when, in UTC', async () => {
    await served();
    const fixture = await opened();

    await resetIssued(fixture);

    expect(text(fixture)).toContain(
      'It works once, until 2026-11-30 00:53 UTC. Hand it to jordan yourself: Vauban sends no mail. Using it signs jordan out everywhere else; their second factors stay.',
    );
  });

  it('says the person’s API tokens keep working through a reset', async () => {
    await served();
    const fixture = await opened();

    await resetIssued(fixture);

    expect(text(fixture)).toContain(
      'Their API tokens keep working. Revoke them if the account may have been misused.',
    );
  });

  it('asks before leaving while a reset link is on screen, naming it', async () => {
    await served();
    const fixture = await opened();

    await resetIssued(fixture);

    expect(fixture.componentInstance.leavingQuestion()).toBe(
      'Leave? The reset link for jordan is shown only here, and leaving loses it.',
    );
  });

  it('offers no reset link for a principal the server offers none for', async () => {
    await served();
    await opened();

    expect(control('Issue a password reset link for ci')).toBeUndefined();
  });

  it('withdraws a reset link waiting to be used, as offered', async () => {
    await served();
    const fixture = await opened({ resets: { resetLinks: [WAITING_RESET], issue: ISSUE_RESET } });

    control('Withdraw the reset link for jordan')!.click();
    await settled(fixture);
    answer(WAITING_RESET.withdraw, null, NO_CONTENT);
    await settled(fixture);
    answer(RESETS, { resetLinks: [], issue: ISSUE_RESET });
    await settled(fixture);

    expect(text(fixture)).toContain('No reset link is waiting.');
  });

  /** Invites alex and answers until the link is on screen. */
  async function invited(fixture: ComponentFixture<Principals>) {
    type('Name of the person to invite', 'alex');
    control('Invite')!.click();
    await settled(fixture);
    answer({ method: 'POST', url: INVITE.href }, ISSUED, CREATED);
    await settled(fixture);
    answer(INVITATIONS, { invitations: [SAM, { ...SAM, name: 'alex' }], invite: INVITE });
    await settled(fixture);
  }

  it('says leaving loses the invitation link, and that the page asks before', async () => {
    await served();
    const fixture = await opened();

    await invited(fixture);

    expect(text(fixture)).toContain(
      'Leaving this page loses it, and the page asks before you leave.',
    );
  });

  it('asks before leaving while the invitation link is on screen, naming it', async () => {
    await served();
    const fixture = await opened();

    await invited(fixture);

    expect(fixture.componentInstance.leavingQuestion()).toBe(
      'Leave? The invitation link for alex is shown only here, and leaving loses it.',
    );
  });

  it('asks before the tab closes while the invitation link is on screen', async () => {
    await served();
    const fixture = await opened();
    await invited(fixture);

    const closing = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(closing);

    expect(closing.defaultPrevented).toBe(true);
  });

  it('lets the tab close when no invitation link is on screen', async () => {
    await served();
    await opened();

    const closing = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(closing);

    expect(closing.defaultPrevented).toBe(false);
  });

  it('withdraws a pending invitation as offered', async () => {
    await served();
    const fixture = await opened();

    control('Withdraw the invitation for sam')!.click();
    answer({ method: 'DELETE', url: SAM.withdraw.href }, null, NO_CONTENT);
    await settled(fixture);
    answer(INVITATIONS, { invitations: [], invite: INVITE });
    await settled(fixture);

    expect(text(fixture)).toContain('No invitation is pending.');
  });

  it('opens sign-up when it is closed', async () => {
    await served();
    const fixture = await opened();

    control('Open sign-up')!.click();
    const sent = answer({ method: 'PUT', url: SWITCH.href }, null, NO_CONTENT);
    await settled(fixture);
    answer(SIGN_UP_REQUESTS, { isOpen: true, requests: [ROBIN], switch: SWITCH });
    await settled(fixture);

    expect(sent).toEqual({ isOpen: true });
    expect(text(fixture)).toContain('Sign-up is open.');
  });

  it('approves a sign-up request as offered', async () => {
    await served();
    const fixture = await opened();

    control('Approve robin')!.click();
    answer({ method: 'POST', url: ROBIN.approve.href }, null, NO_CONTENT);
    await settled(fixture);
    answer(SIGN_UP_REQUESTS, { isOpen: false, requests: [], switch: SWITCH });
    await settled(fixture);

    expect(text(fixture)).toContain('No request is waiting.');
  });

  it('declines a sign-up request as offered', async () => {
    await served();
    const fixture = await opened();

    control('Decline robin')!.click();
    answer({ method: 'DELETE', url: ROBIN.decline.href }, null, NO_CONTENT);
    await settled(fixture);
    answer(SIGN_UP_REQUESTS, { isOpen: false, requests: [], switch: SWITCH });
    await settled(fixture);

    expect(text(fixture)).toContain('No request is waiting.');
  });

  it('requires a second factor of everyone when it is left to each', async () => {
    await served();
    const fixture = await opened();

    control('Require of everyone')!.click();
    const sent = answer({ method: 'PUT', url: CHANGE_POLICY.href }, null, NO_CONTENT);
    await settled(fixture);
    answer(POLICY, { isRequired: true, change: CHANGE_POLICY });
    await settled(fixture);

    expect(sent).toEqual({ isRequired: true });
    expect(text(fixture)).toContain('Required of everyone.');
  });

  it('resets a person’s second factors, and offers no reset for a service account', async () => {
    await served();
    const fixture = await opened();

    control('Reset second factors of jordan')!.click();
    answer({ method: 'DELETE', url: JORDAN.affordances.resetFactors.href }, null, NO_CONTENT);
    await settled(fixture);

    expect(control('Reset second factors of ci')).toBeUndefined();
    expect(text(fixture)).toContain('The second factors of jordan are reset.');
  });

  it('reads the next page of principals as offered', async () => {
    await served();
    const next = { method: 'GET', href: '/api/principals?after=jordan' };
    const fixture = await opened({ principals: { principals: [CI, JORDAN], next } });

    control('More principals')!.click();
    answer({ method: 'GET', url: next.href }, { principals: [{ ...JORDAN, name: 'kim' }] });
    await settled(fixture);

    expect(text(fixture)).toContain('kim');
    expect(control('More principals')).toBeUndefined();
  });

  it('asks for a fresh proof when the server holds an invitation for one, then sends it', async () => {
    await served();
    const fixture = await opened();

    type('Name of the person to invite', 'alex');
    control('Invite')!.click();
    await settled(fixture);
    answer({ method: 'POST', url: INVITE.href }, PROOF_REQUIRED, FORBIDDEN);
    await settled(fixture);
    expect(document.querySelector('[role="dialog"]')?.textContent).toContain('To invite alex.');
    type('Code from your authenticator app (required)', '654321');
    control('Confirm')!.click();
    await settled(fixture);
    answer({ method: 'POST', url: PROVE_WITH_CODE.href }, null, NO_CONTENT);
    await settled(fixture);
    const resent = answer({ method: 'POST', url: INVITE.href }, ISSUED, CREATED);
    await settled(fixture);
    answer(INVITATIONS, { invitations: [SAM], invite: INVITE });
    await settled(fixture);

    expect(resent).toEqual({ name: 'alex' });
    expect(text(fixture)).toContain(ISSUED.link);
  });

  it('proves the session by its password when the administrator holds no second factor', async () => {
    await served();
    const fixture = await opened();

    control('Approve robin')!.click();
    answer(
      { method: 'POST', url: ROBIN.approve.href },
      { ...PROOF_REQUIRED, affordances: { proveWithPassword: PROVE_WITH_CODE } },
      FORBIDDEN,
    );
    await settled(fixture);
    type('Your password (required)', 'correct horse battery staple');
    control('Confirm')!.click();
    await settled(fixture);
    const proof = answer({ method: 'POST', url: PROVE_WITH_CODE.href }, null, NO_CONTENT);
    await settled(fixture);
    answer({ method: 'POST', url: ROBIN.approve.href }, null, NO_CONTENT);
    await settled(fixture);
    answer(SIGN_UP_REQUESTS, { isOpen: false, requests: [], switch: SWITCH });
    await settled(fixture);

    expect(proof).toEqual({ password: 'correct horse battery staple' });
    expect(text(fixture)).toContain('No request is waiting.');
  });

  it('shows a refused change in place, with its code', async () => {
    await served();
    const fixture = await opened();

    control('Approve robin')!.click();
    answer(
      { method: 'POST', url: ROBIN.approve.href },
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

  it('says there are no principals for you to administer when the home leads to none of them', async () => {
    await served({ affordances: {} });

    const fixture = TestBed.createComponent(Principals);
    fixture.detectChanges();
    await settled(fixture);

    expect(text(fixture)).toContain('There are no principals for you to administer.');
  });

  it('says the principals cannot be read for now when the home cannot be read', async () => {
    await served();
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(Principals);
    fixture.detectChanges();
    await settled(fixture);

    expect([
      document.querySelector('[role="alert"]')?.textContent?.trim(),
      ((fixture.nativeElement as HTMLElement).textContent ?? '').includes(
        'There are no principals for you to administer.',
      ),
    ]).toEqual(['This is unavailable for now. Try again in a moment.', false]);
  });
});
