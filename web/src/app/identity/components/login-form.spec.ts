import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { Session } from '@core/session/session';
import { PAGE } from '../sign-in.service';
import { LoginForm } from './login-form';
import { expectFocusedAndBusy } from '@shared/sending.testing';

type SignedOutAffordances = components['schemas']['SignedOutAffordances'];

@Component({ template: '' })
class Screen {}

const SIGN_IN = { method: 'POST', href: '/api/session' };
const WITH_PROVIDER = { method: 'GET', href: '/api/session/provider' };
const SIGN_UP = { method: 'POST', href: '/api/sign-up-requests' };
const UNAUTHORIZED = { status: 401, statusText: 'Unauthorized' };
const PRINCIPALS = { method: 'GET', href: '/api/principals' };

const SIGNED_IN = {
  principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' },
  affordances: {
    secondFactors: { method: 'GET', href: '/api/second-factors' },
    tokens: { method: 'GET', href: '/api/tokens' },
    signOut: { method: 'DELETE', href: '/api/session' },
  },
};

describe('LoginForm', () => {
  let page: { assign: ReturnType<typeof vi.fn> };

  beforeEach(() => {
    page = { assign: vi.fn() };
    TestBed.configureTestingModule({
      providers: [
        provideRouter([{ path: '**', component: Screen }]),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: PAGE, useValue: page },
      ],
    });
  });

  async function sessionAnswered(body: object, options?: { status: number; statusText: string }) {
    const loading = TestBed.inject(Session).load();
    TestBed.inject(HttpTestingController).expectOne('/api/session').flush(body, options);
    await loading;
  }

  async function signedOutWith(affordances: SignedOutAffordances) {
    await sessionAnswered(
      {
        type: 'urn:vauban:problem:session-required',
        detail: 'Sign in to continue.',
        status: 401,
        affordances,
      },
      UNAUTHORIZED,
    );
  }

  async function openedWith(affordances: SignedOutAffordances, problem?: string) {
    await signedOutWith(affordances);
    const fixture = TestBed.createComponent(LoginForm);
    if (problem !== undefined) {
      fixture.componentRef.setInput('problem', problem);
    }
    fixture.detectChanges();
    return fixture;
  }

  async function openedAt(inputs: Record<string, string>) {
    await signedOutWith({ signIn: SIGN_IN });
    const fixture = TestBed.createComponent(LoginForm);
    for (const [name, value] of Object.entries(inputs)) {
      fixture.componentRef.setInput(name, value);
    }
    fixture.detectChanges();
    return fixture;
  }

  function element(fixture: ComponentFixture<LoginForm>) {
    return fixture.nativeElement as HTMLElement;
  }

  async function signInAs(fixture: ComponentFixture<LoginForm>, name: string, password: string) {
    for (const [id, value] of [
      ['name', name],
      ['password', password],
    ]) {
      const field = element(fixture).querySelector<HTMLInputElement>(`#${id}`);
      field!.value = value;
      field!.dispatchEvent(new Event('input'));
    }
    element(fixture).querySelector<HTMLButtonElement>('button[type="submit"]')!.click();
    await fixture.whenStable();
  }

  function answerSignIn(body: object, options: { status: number; statusText: string }) {
    TestBed.inject(HttpTestingController)
      .expectOne({ method: 'POST', url: '/api/session' })
      .flush(body, options);
  }

  async function settled(fixture: ComponentFixture<LoginForm>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  async function homeAnswered(fixture: ComponentFixture<LoginForm>) {
    TestBed.inject(HttpTestingController)
      .expectOne({ method: 'GET', url: '/api' })
      .flush({ affordances: {} });
    await settled(fixture);
  }

  function providerButton(fixture: ComponentFixture<LoginForm>) {
    return Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll<HTMLButtonElement>('button'),
    ).find((button) => button.textContent?.includes('identity provider'));
  }

  function refusal(fixture: ComponentFixture<LoginForm>) {
    return (fixture.nativeElement as HTMLElement)
      .querySelector('p[role="alert"]')
      ?.textContent?.trim();
  }

  it('asks the person to sign in, in those words', async () => {
    const fixture = await openedWith({ signIn: SIGN_IN });

    expect(element(fixture).querySelector('h1')?.textContent?.trim()).toBe(
      'Sign in to your account',
    );
    expect(element(fixture).querySelector('button[type="submit"]')?.textContent?.trim()).toBe(
      'Sign in',
    );
    expect(element(fixture).textContent).not.toMatch(/log ?in/i);
  });

  it('keeps the focus on a busy button while signing in, and sends nothing more when pressed again', async () => {
    const fixture = await openedWith({ signIn: SIGN_IN });
    const button = element(fixture).querySelector<HTMLButtonElement>('button[type="submit"]')!;
    button.focus();

    void signInAs(fixture, 'alex', 'correct horse battery staple');
    await settled(fixture);
    button.click();
    await settled(fixture);

    expectFocusedAndBusy(button);
    answerSignIn({ detail: 'Wrong name or password.' }, UNAUTHORIZED);
    await settled(fixture);
    expect(document.activeElement).toBe(button);
  });

  it('puts focus in the name field', async () => {
    const fixture = await openedWith({ signIn: SIGN_IN });
    await fixture.whenStable();

    expect(document.activeElement).toBe(element(fixture).querySelector('#name'));
  });

  it('offers no link that leads back to the screen it is on', async () => {
    const fixture = await openedWith({ signIn: SIGN_IN, signUp: SIGN_UP });
    const here = new URL(TestBed.inject(Router).url, document.baseURI).href;

    const links = Array.from(element(fixture).querySelectorAll<HTMLAnchorElement>('a'));

    expect(links.filter((link) => !link.href || link.href === here)).toEqual([]);
  });

  async function homeOffering(affordances: object) {
    const loading = TestBed.inject(ApiHome).load();
    TestBed.inject(HttpTestingController).expectOne('/api').flush({ affordances });
    await loading;
  }

  const FORGOT = 'Forgot your password? Ask an install administrator for a reset link.';

  it('tells a person who forgot their password whom to ask, where reset links are offered', async () => {
    await homeOffering({ passwordResetUses: { method: 'POST', href: '/api/password-reset-uses' } });
    const fixture = await openedWith({ signIn: SIGN_IN });

    expect(element(fixture).textContent?.replace(/\s+/g, ' ')).toContain(FORGOT);
  });

  it('says nothing of reset links where none is offered', async () => {
    await homeOffering({});
    const fixture = await openedWith({ signIn: SIGN_IN });

    expect(element(fixture).textContent?.replace(/\s+/g, ' ')).not.toContain(FORGOT);
  });

  it('offers the identity provider when the signed-out view does', async () => {
    const fixture = await openedWith({ signIn: SIGN_IN, signInWithProvider: WITH_PROVIDER });

    expect(providerButton(fixture)).toBeDefined();
  });

  it('offers no identity provider when the signed-out view offers none', async () => {
    const fixture = await openedWith({ signIn: SIGN_IN });

    expect(providerButton(fixture)).toBeUndefined();
  });

  it('sends the whole page to the provider sign-in it was offered', async () => {
    const fixture = await openedWith({
      signIn: SIGN_IN,
      signInWithProvider: { method: 'GET', href: '/api/session/provider?offered' },
    });

    providerButton(fixture)?.click();

    expect(page.assign).toHaveBeenCalledWith('/api/session/provider?offered');
  });

  it('says nothing went wrong when it was opened without a problem', async () => {
    const fixture = await openedWith({ signIn: SIGN_IN });

    expect(refusal(fixture)).toBeUndefined();
  });

  it.each([
    [
      'provider-sign-in-unknown',
      'This sign-in has ended or was never started here. Sign in again.',
    ],
    [
      'provider-token-refused',
      "The identity provider's answer could not be verified. Sign in again.",
    ],
    ['provider-unavailable', 'The identity provider could not be reached. Try again in a moment.'],
    [
      'provider-second-factor-missing',
      'This install requires a second factor, and the identity provider did not say you used one. Sign in at the provider with a second factor.',
    ],
    [
      'provider-name-invalid',
      'The identity provider gave no name Vauban can use. Ask an administrator.',
    ],
    ['provider-principal-inactive', 'This account is not active. Ask an administrator.'],
    [
      'provider-name-taken',
      'Another account holds the name the identity provider gave. Ask an administrator.',
    ],
    ['identity-unavailable', 'Signing in is unavailable for now. Try again in a moment.'],
  ])('says in words why a provider sign-in was refused: %s', async (kind, sentence) => {
    const fixture = await openedWith({ signIn: SIGN_IN }, `urn:vauban:problem:${kind}`);

    expect(refusal(fixture)).toBe(sentence);
  });

  it('says only that signing in did not complete for a problem it does not know', async () => {
    const fixture = await openedWith({ signIn: SIGN_IN }, 'urn:vauban:problem:something-new');

    expect(refusal(fixture)).toBe('Signing in did not complete. Sign in again.');
  });

  it('never shows the problem it was given, whatever it carries', async () => {
    const fixture = await openedWith(
      { signIn: SIGN_IN },
      `<img src=x onerror=alert(1)>${'urn:vauban:problem:provider-name-taken'.repeat(100)}`,
    );

    expect(refusal(fixture)).toBe('Signing in did not complete. Sign in again.');
    expect((fixture.nativeElement as HTMLElement).querySelector('img')).toBeNull();
  });

  it('signs in with a name and a password, and returns to the URL it was on', async () => {
    const fixture = await openedAt({ return: '/supply/findings?severity=critical' });

    await signInAs(fixture, 'alex', 'a long enough passphrase');
    answerSignIn(SIGNED_IN, { status: 201, statusText: 'Created' });
    await settled(fixture);
    await homeAnswered(fixture);

    expect(TestBed.inject(Router).url).toBe('/supply/findings?severity=critical');
  });

  it('offers what the home offers the person once signed in', async () => {
    const fixture = await openedAt({});

    await signInAs(fixture, 'alex', 'a long enough passphrase');
    answerSignIn(SIGNED_IN, { status: 201, statusText: 'Created' });
    await settled(fixture);
    TestBed.inject(HttpTestingController)
      .expectOne({ method: 'GET', url: '/api' })
      .flush({ affordances: { principals: PRINCIPALS } });
    await settled(fixture);

    expect(TestBed.inject(ApiHome).affordances()).toEqual({ principals: PRINCIPALS });
  });

  it('goes to the overview after a sign-in that names no URL to return to', async () => {
    const fixture = await openedAt({});

    await signInAs(fixture, 'alex', 'a long enough passphrase');
    answerSignIn(SIGNED_IN, { status: 201, statusText: 'Created' });
    await settled(fixture);
    await homeAnswered(fixture);

    expect(TestBed.inject(Router).url).toBe('/supply');
  });

  it('ignores a URL to return to that names another origin', async () => {
    const fixture = await openedAt({ return: '//evil.example/supply' });

    await signInAs(fixture, 'alex', 'a long enough passphrase');
    answerSignIn(SIGNED_IN, { status: 201, statusText: 'Created' });
    await settled(fixture);
    await homeAnswered(fixture);

    expect(TestBed.inject(Router).url).toBe('/supply');
  });

  it('says why a sign-in was refused, beside the form, and stays', async () => {
    const fixture = await openedAt({});

    await signInAs(fixture, 'alex', 'not the password');
    answerSignIn(
      {
        type: 'urn:vauban:problem:sign-in-refused',
        detail: 'The name or the password is not right.',
        status: 401,
      },
      UNAUTHORIZED,
    );
    await settled(fixture);

    expect(refusal(fixture)).toBe('The name or the password is not right.');
    expect(TestBed.inject(Session).isAuthenticated()).toBe(false);
  });

  function reveal(fixture: ComponentFixture<LoginForm>) {
    element(fixture).querySelector<HTMLButtonElement>('button[aria-controls="password"]')!.click();
    fixture.detectChanges();
  }

  function passwordType(fixture: ComponentFixture<LoginForm>) {
    return element(fixture).querySelector<HTMLInputElement>('#password')!.type;
  }

  it('lets the person show the password they are typing', async () => {
    const fixture = await openedAt({});

    reveal(fixture);

    expect(passwordType(fixture)).toBe('text');
  });

  it('keeps the password shown after a refused sign-in', async () => {
    const fixture = await openedAt({});
    reveal(fixture);

    await signInAs(fixture, 'alex', 'not the password');
    answerSignIn(
      {
        type: 'urn:vauban:problem:sign-in-refused',
        detail: 'The name or the password is not right.',
        status: 401,
      },
      UNAUTHORIZED,
    );
    await settled(fixture);

    expect(passwordType(fixture)).toBe('text');
  });

  it('says the session ended when it did', async () => {
    const fixture = await openedAt({ session: 'ended' });

    expect(element(fixture).textContent).toContain('Your session ended.');
  });

  it('says nothing of an ended session when none ended', async () => {
    const fixture = await openedAt({});

    expect(element(fixture).textContent).not.toContain('Your session ended.');
  });

  it('offers sign-up when the server does', async () => {
    const fixture = await openedWith({ signIn: SIGN_IN, signUp: SIGN_UP });

    expect(element(fixture).querySelector('a[href="/signup"]')).not.toBeNull();
  });

  it('offers no sign-up when the server offers none', async () => {
    const fixture = await openedWith({ signIn: SIGN_IN });

    expect(element(fixture).querySelector('a[href="/signup"]')).toBeNull();
  });

  it('asks for the second step while a second factor is due, not for a password', async () => {
    await sessionAnswered(
      {
        type: 'urn:vauban:problem:second-factor-required',
        detail: 'Prove your second factor, or type a recovery code, to finish signing in.',
        status: 401,
        affordances: {
          signOut: { method: 'DELETE', href: '/api/session' },
          useRecoveryCode: { method: 'POST', href: '/api/session/recovery-code' },
        },
      },
      UNAUTHORIZED,
    );
    const fixture = TestBed.createComponent(LoginForm);
    fixture.detectChanges();

    expect(element(fixture).querySelector('vb-second-step-form #recovery-code')).not.toBeNull();
    expect(element(fixture).querySelector('#password')).toBeNull();
  });

  it('asks to enrol a second factor while the install requires one, not for a password', async () => {
    await sessionAnswered(
      {
        type: 'urn:vauban:problem:second-factor-enrolment-required',
        detail: 'This install requires a second factor. Enrol one to finish signing in.',
        status: 401,
        affordances: {
          signOut: { method: 'DELETE', href: '/api/session' },
          enrolTotp: { method: 'POST', href: '/api/session/enrolment/totp' },
          enrolPasskey: { method: 'POST', href: '/api/session/enrolment/passkey' },
        },
      },
      UNAUTHORIZED,
    );
    const fixture = TestBed.createComponent(LoginForm);
    fixture.detectChanges();

    expect(element(fixture).querySelector('vb-enrolment-form h1')?.textContent).toContain(
      'Set up a second factor',
    );
    expect(element(fixture).querySelector('#password')).toBeNull();
  });

  it('says why the second step ended when it sends the person back to the password', async () => {
    await sessionAnswered(
      {
        type: 'urn:vauban:problem:second-factor-required',
        detail: 'Prove your second factor, or type a recovery code, to finish signing in.',
        status: 401,
        affordances: {
          signOut: { method: 'DELETE', href: '/api/session' },
          useRecoveryCode: { method: 'POST', href: '/api/session/recovery-code' },
        },
      },
      UNAUTHORIZED,
    );
    const fixture = TestBed.createComponent(LoginForm);
    fixture.detectChanges();
    const field = element(fixture).querySelector<HTMLInputElement>('#recovery-code')!;
    field.value = 'abcd-efgh-ijkm-npqr';
    field.dispatchEvent(new Event('input'));
    field.closest('form')!.querySelector<HTMLButtonElement>('button[type="submit"]')!.click();
    await fixture.whenStable();
    TestBed.inject(HttpTestingController).expectOne('/api/session/recovery-code').flush(
      {
        type: 'urn:vauban:problem:sign-in-throttled',
        detail: 'Too many attempts. Wait before trying again.',
        status: 429,
      },
      { status: 429, statusText: 'Too Many Requests' },
    );
    await settled(fixture);
    TestBed.inject(HttpTestingController)
      .expectOne({ method: 'GET', url: '/api/session' })
      .flush(
        {
          type: 'urn:vauban:problem:session-required',
          detail: 'Sign in to continue.',
          status: 401,
          affordances: { signIn: SIGN_IN },
        },
        UNAUTHORIZED,
      );
    await settled(fixture);

    expect(element(fixture).querySelector('#password')).not.toBeNull();
    expect(refusal(fixture)).toBe('Too many attempts. Wait before trying again.');
  });

  it('says signing in is unavailable when the server answers no problem', async () => {
    const fixture = await openedAt({});

    await signInAs(fixture, 'alex', 'a long enough passphrase');
    answerSignIn({}, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect(refusal(fixture)).toBe('Signing in is unavailable for now. Try again in a moment.');
  });

  it('says signing in is unavailable when the server could not say how to sign in', async () => {
    await sessionAnswered({}, { status: 503, statusText: 'Service Unavailable' });
    const fixture = TestBed.createComponent(LoginForm);
    fixture.detectChanges();

    await signInAs(fixture, 'alex', 'a long enough passphrase');
    await settled(fixture);

    expect(refusal(fixture)).toBe('Signing in is unavailable for now. Try again in a moment.');
  });
});
