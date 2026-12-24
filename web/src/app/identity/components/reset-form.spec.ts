import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { ApiHome } from '@core/api-home/api-home';
import { ResetForm } from './reset-form';
import { expectFocusedAndBusy } from '@shared/sending.testing';

@Component({ template: '' })
class Screen {}

const RESET = { method: 'POST', href: '/api/password-reset-uses' };
const LOOKUP = { method: 'POST', href: '/api/password-reset-lookups' };
const OK = { status: 200, statusText: 'OK' };
const PASSWORD = 'violet tractor mumbles quietly';

const NO_CONTENT = { status: 204, statusText: 'No Content' };
const NOT_FOUND = { status: 404, statusText: 'Not Found' };
const UNPROCESSABLE = { status: 422, statusText: 'Unprocessable Content' };

describe('ResetForm', () => {
  let server: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([
          { path: 'reset', component: ResetForm },
          { path: '**', component: Screen },
        ]),
        provideHttpClient(),
        provideHttpClientTesting(),
      ],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { passwordResetUses: RESET } });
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

  function setIt() {
    Array.from(document.querySelectorAll<HTMLButtonElement>('button'))
      .find((button) => button.textContent?.trim() === 'Set the new password')!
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

  async function sent(harness: RouterTestingHarness) {
    type('New password (required)', PASSWORD);
    setIt();
    await settled(harness);
    return server.expectOne({ method: 'POST', url: RESET.href });
  }

  it('says who issued the link and that it works once', async () => {
    const harness = await openedAt('/reset#Xk2q-secret');

    expect(text(harness)).toContain('Choose a new password');
    expect(text(harness)).toContain('An install administrator issued this link. It works once.');
  });

  it('keeps the focus on a busy button while setting the new password, and sends nothing more when pressed again', async () => {
    const harness = await openedAt('/reset#Xk2q-secret');
    type('New password (required)', PASSWORD);
    const button = document.querySelector<HTMLButtonElement>('button[type="submit"]')!;
    button.focus();

    button.click();
    await settled(harness);
    button.click();
    await settled(harness);

    server.expectOne({ method: 'POST', url: RESET.href });
    expectFocusedAndBusy(button);
  });

  it('sets the password chosen with the secret the link carries, then says what changed', async () => {
    const harness = await openedAt('/reset#Xk2q-secret');

    const reset = await sent(harness);
    reset.flush(null, NO_CONTENT);
    await settled(harness);

    expect(reset.request.body).toEqual({ secret: 'Xk2q-secret', password: PASSWORD });
    expect(text(harness)).toContain('Your password is set');
    expect(text(harness)).toContain(
      'Your other sessions are signed out. Your second factors are unchanged.',
    );
    expect(document.querySelector('a[href="/login"]')?.textContent?.trim()).toBe('Sign in');
  });

  it('says in one sentence a link that no longer works', async () => {
    const harness = await openedAt('/reset#Xk2q-secret');

    (await sent(harness)).flush(
      {
        type: 'urn:vauban:problem:password-reset-invalid',
        detail:
          'This reset link no longer works: it was used, withdrawn or it expired. Ask an install administrator for a new one.',
        status: 404,
      },
      NOT_FOUND,
    );
    await settled(harness);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'This reset link no longer works: it was used, withdrawn or it expired. Ask an install administrator for a new one.',
    );
  });

  it('shows why a password is refused, with what the estimator suggests', async () => {
    const harness = await openedAt('/reset#Xk2q-secret');

    (await sent(harness)).flush(
      {
        type: 'urn:vauban:problem:password-guessable',
        detail: 'This password would be among the first an attacker tries.',
        status: 422,
        suggestions: ['Add another word or two.'],
      },
      UNPROCESSABLE,
    );
    await settled(harness);

    const alert = document.querySelector('[role="alert"]')?.textContent ?? '';
    expect(alert).toContain('This password would be among the first an attacker tries.');
    expect(alert).toContain('Add another word or two.');
  });

  it('says so when the link holds no secret', async () => {
    const harness = await openedAt('/reset');

    expect(text(harness)).toContain('This link holds no password reset.');
  });

  function signIn() {
    return document.querySelector<HTMLAnchorElement>('a[href="/login"]')?.textContent?.trim();
  }

  function asksForAPassword(harness: RouterTestingHarness) {
    return (
      !!document.querySelector('input[autocomplete="new-password"]') ||
      text(harness).includes('Choose a new password')
    );
  }

  it('offers to sign in from a link without a secret, and asks for no password', async () => {
    const harness = await openedAt('/reset');

    expect([signIn(), asksForAPassword(harness)]).toEqual(['Sign in', false]);
  });

  it('moves focus to Sign in once the link is found no longer working on setting it', async () => {
    const harness = await openedAt('/reset#Xk2q-secret');

    (await sent(harness)).flush(
      {
        type: 'urn:vauban:problem:password-reset-invalid',
        detail:
          'This reset link no longer works: it was used, withdrawn or it expired. Ask an install administrator for a new one.',
        status: 404,
      },
      NOT_FOUND,
    );
    await settled(harness);

    expect(document.activeElement).toBe(document.querySelector('a[href="/login"]'));
  });

  it('offers to sign in once the link no longer works, and asks for no password', async () => {
    const harness = await openedAt('/reset#Xk2q-secret');

    (await sent(harness)).flush(
      {
        type: 'urn:vauban:problem:password-reset-invalid',
        detail:
          'This reset link no longer works: it was used, withdrawn or it expired. Ask an install administrator for a new one.',
        status: 404,
      },
      NOT_FOUND,
    );
    await settled(harness);

    expect([signIn(), asksForAPassword(harness)]).toEqual(['Sign in', false]);
  });

  describe('where the link can be looked up', () => {
    beforeEach(async () => {
      const loading = TestBed.inject(ApiHome).load();
      server
        .expectOne('/api')
        .flush({ affordances: { passwordResetUses: RESET, passwordResetLookups: LOOKUP } });
      await loading;
    });

    it('names the person the link is for, for a password manager too', async () => {
      const harness = await openedAt('/reset#Xk2q-secret');
      const looked = server.expectOne({ method: 'POST', url: LOOKUP.href });
      looked.flush({ name: 'jordan', expiresAt: 1_796_000_000 }, OK);
      await settled(harness);

      expect(looked.request.body).toEqual({ secret: 'Xk2q-secret' });
      expect(text(harness)).toContain('For jordan.');
      const username = document.querySelector<HTMLInputElement>('input[autocomplete="username"]');
      expect(username?.value).toBe('jordan');
    });

    it('says at once that a link no longer works, offering no password to choose', async () => {
      const harness = await openedAt('/reset#Xk2q-secret');
      server.expectOne({ method: 'POST', url: LOOKUP.href }).flush(
        {
          type: 'urn:vauban:problem:password-reset-invalid',
          detail:
            'This reset link no longer works: it was used, withdrawn or it expired. Ask an install administrator for a new one.',
          status: 404,
        },
        NOT_FOUND,
      );
      await settled(harness);

      expect(document.querySelector('[role="alert"]')?.textContent).toContain(
        'This reset link no longer works',
      );
      expect(document.querySelector('#reset-password')).toBeNull();
    });

    it('offers to sign in at once from a link that no longer works', async () => {
      const harness = await openedAt('/reset#Xk2q-secret');
      server.expectOne({ method: 'POST', url: LOOKUP.href }).flush(
        {
          type: 'urn:vauban:problem:password-reset-invalid',
          detail:
            'This reset link no longer works: it was used, withdrawn or it expired. Ask an install administrator for a new one.',
          status: 404,
        },
        NOT_FOUND,
      );
      await settled(harness);

      expect([signIn(), asksForAPassword(harness)]).toEqual(['Sign in', false]);
    });
  });
});
