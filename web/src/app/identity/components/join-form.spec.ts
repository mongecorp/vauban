import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { ApiHome } from '@core/api-home/api-home';
import { JoinForm } from './join-form';
import { expectFocusedAndBusy } from '@shared/sending.testing';

@Component({ template: '' })
class Screen {}

const ACCEPT = { method: 'POST', href: '/api/invitation-acceptances' };
const PASSWORD = 'violet tractor mumbles quietly';
const PRINCIPALS = { method: 'GET', href: '/api/principals' };

const SIGNED_IN = {
  principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' },
  affordances: {
    secondFactors: { method: 'GET', href: '/api/second-factors' },
    tokens: { method: 'GET', href: '/api/tokens' },
    signOut: { method: 'DELETE', href: '/api/session' },
  },
};

const ENROLMENT_DUE = {
  type: 'urn:vauban:problem:second-factor-enrolment-required',
  detail: 'This install requires a second factor. Enrol one to finish signing in.',
  status: 401,
  affordances: {
    signOut: { method: 'DELETE', href: '/api/session' },
    enrolTotp: { method: 'POST', href: '/api/session/enrolment/totp' },
  },
};

const CREATED = { status: 201, statusText: 'Created' };
const UNAUTHORIZED = { status: 401, statusText: 'Unauthorized' };
const ACCEPTED = { status: 202, statusText: 'Accepted' };
const NOT_FOUND = { status: 404, statusText: 'Not Found' };
const UNPROCESSABLE = { status: 422, statusText: 'Unprocessable Content' };

describe('JoinForm', () => {
  let server: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([
          { path: 'join', component: JoinForm },
          { path: '**', component: Screen },
        ]),
        provideHttpClient(),
        provideHttpClientTesting(),
      ],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { invitationAcceptances: ACCEPT } });
    await loading;
  });

  afterEach(() => server.verify());

  async function openedAt(url: string) {
    const harness = await RouterTestingHarness.create(url);
    harness.detectChanges();
    return harness;
  }

  function type(label: string, value: string) {
    const labelled = Array.from(document.querySelectorAll('label')).find(
      (candidate) => candidate.textContent?.trim() === label,
    );
    const field = document.getElementById(labelled!.htmlFor) as HTMLInputElement;
    field.value = value;
    field.dispatchEvent(new Event('input'));
  }

  function join() {
    Array.from(document.querySelectorAll<HTMLButtonElement>('button'))
      .find((button) => button.textContent?.trim() === 'Join')!
      .click();
  }

  async function settled(harness: RouterTestingHarness) {
    await new Promise((answered) => setTimeout(answered));
    await harness.fixture.whenStable();
    harness.detectChanges();
  }

  function text(harness: RouterTestingHarness) {
    return (harness.routeNativeElement?.textContent ?? '').replace(/\s+/g, ' ');
  }

  it('lets the person show the password they are choosing', async () => {
    const harness = await openedAt('/join#Xk2q-secret');

    document.querySelector<HTMLButtonElement>('button[aria-controls="join-password"]')!.click();
    harness.detectChanges();

    expect(document.querySelector<HTMLInputElement>('#join-password')!.type).toBe('text');
  });

  it('keeps the focus on a busy button while joining, and sends nothing more when pressed again', async () => {
    const harness = await openedAt('/join#Xk2q-secret');
    type('Choose a password (required)', PASSWORD);
    const button = document.querySelector<HTMLButtonElement>('button[type="submit"]')!;
    button.focus();

    button.click();
    await settled(harness);
    button.click();
    await settled(harness);

    server.expectOne({ method: 'POST', url: ACCEPT.href });
    expectFocusedAndBusy(button);
    expect(button.textContent?.trim()).toBe('Joining…');
  });

  it('joins with the secret the link carries and the password chosen, then signs the person in', async () => {
    const harness = await openedAt('/join#Xk2q-secret');

    type('Choose a password (required)', PASSWORD);
    join();
    await settled(harness);
    const accepted = server.expectOne({ method: 'POST', url: ACCEPT.href });
    accepted.flush(SIGNED_IN, CREATED);
    await settled(harness);
    server.expectOne('/api/session').flush(SIGNED_IN);
    await settled(harness);
    server.expectOne('/api').flush({ affordances: {} });
    await settled(harness);

    expect(accepted.request.body).toEqual({ secret: 'Xk2q-secret', password: PASSWORD });
    expect(TestBed.inject(Router).url).toBe('/supply');
  });

  it('offers what the home offers the person once joined', async () => {
    const harness = await openedAt('/join#Xk2q-secret');

    type('Choose a password (required)', PASSWORD);
    join();
    await settled(harness);
    server.expectOne({ method: 'POST', url: ACCEPT.href }).flush(SIGNED_IN, CREATED);
    await settled(harness);
    server.expectOne('/api/session').flush(SIGNED_IN);
    await settled(harness);
    server.expectOne('/api').flush({ affordances: { principals: PRINCIPALS } });
    await settled(harness);

    expect(TestBed.inject(ApiHome).affordances()).toEqual({ principals: PRINCIPALS });
  });

  it('leads to enrolling a second factor when the install requires one', async () => {
    const harness = await openedAt('/join#Xk2q-secret');

    type('Choose a password (required)', PASSWORD);
    join();
    await settled(harness);
    server.expectOne({ method: 'POST', url: ACCEPT.href }).flush(ENROLMENT_DUE, ACCEPTED);
    await settled(harness);
    server.expectOne('/api/session').flush(ENROLMENT_DUE, UNAUTHORIZED);
    await settled(harness);

    expect(TestBed.inject(Router).url).toBe('/login');
  });

  it('says why a password is refused, with what the estimator suggests', async () => {
    const harness = await openedAt('/join#Xk2q-secret');

    type('Choose a password (required)', 'password1234567');
    join();
    await settled(harness);
    server.expectOne({ method: 'POST', url: ACCEPT.href }).flush(
      {
        type: 'urn:vauban:problem:password-guessable',
        detail: 'This password is too easy to guess.',
        status: 422,
        suggestions: ['Add another word or two.'],
      },
      UNPROCESSABLE,
    );
    await settled(harness);

    expect(text(harness)).toContain('This password is too easy to guess.');
    expect(text(harness)).toContain('Add another word or two.');
  });

  it('says the invitation no longer opens when it was used, expired or withdrawn', async () => {
    const harness = await openedAt('/join#Xk2q-secret');

    type('Choose a password (required)', PASSWORD);
    join();
    await settled(harness);
    server.expectOne({ method: 'POST', url: ACCEPT.href }).flush(
      {
        type: 'urn:vauban:problem:invitation-unknown',
        detail: 'This invitation was used, has expired or was withdrawn.',
        status: 404,
      },
      NOT_FOUND,
    );
    await settled(harness);

    expect(text(harness)).toContain('This invitation was used, has expired or was withdrawn.');
  });

  it('says a link without a secret holds no invitation', async () => {
    const harness = await openedAt('/join');

    expect(text(harness)).toContain('This link holds no invitation.');
  });

  function signIn() {
    return document.querySelector<HTMLAnchorElement>('a[href="/login"]')?.textContent?.trim();
  }

  function asksForAPassword(harness: RouterTestingHarness) {
    return (
      !!document.querySelector('input[autocomplete="new-password"]') ||
      text(harness).includes('Choose the password')
    );
  }

  it('offers to sign in from a link without a secret, and asks for no password', async () => {
    const harness = await openedAt('/join');

    expect([signIn(), asksForAPassword(harness)]).toEqual(['Sign in', false]);
  });

  it('offers to sign in once the invitation no longer opens, and asks for no password', async () => {
    const harness = await openedAt('/join#Xk2q-secret');
    type('Choose a password (required)', PASSWORD);
    join();
    await settled(harness);
    server.expectOne({ method: 'POST', url: ACCEPT.href }).flush(
      {
        type: 'urn:vauban:problem:invitation-invalid',
        detail: 'This invitation cannot be accepted: it was used, withdrawn or has expired.',
        status: 404,
      },
      NOT_FOUND,
    );
    await settled(harness);

    expect([
      document.querySelector('[role="alert"]')?.textContent?.trim(),
      signIn(),
      asksForAPassword(harness),
    ]).toEqual([
      'This invitation cannot be accepted: it was used, withdrawn or has expired.',
      'Sign in',
      false,
    ]);
  });

  it('moves focus to Sign in once the invitation no longer opens', async () => {
    const harness = await openedAt('/join#Xk2q-secret');
    type('Choose a password (required)', PASSWORD);
    join();
    await settled(harness);
    server.expectOne({ method: 'POST', url: ACCEPT.href }).flush(
      {
        type: 'urn:vauban:problem:invitation-invalid',
        detail: 'This invitation cannot be accepted: it was used, withdrawn or has expired.',
        status: 404,
      },
      NOT_FOUND,
    );
    await settled(harness);

    expect(document.activeElement).toBe(document.querySelector('a[href="/login"]'));
  });
});
