import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { components } from '@contract';
import { PAGE } from '../sign-in.service';
import { LoginForm } from './login-form';

type SignedOutAffordances = components['schemas']['SignedOutAffordances'];

const SIGN_IN = { method: 'GET', href: '/api/session' };
const WITH_PROVIDER = { method: 'GET', href: '/api/session/provider' };

describe('LoginForm', () => {
  let page: { assign: ReturnType<typeof vi.fn> };

  beforeEach(() => {
    page = { assign: vi.fn() };
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: PAGE, useValue: page },
      ],
    });
  });

  function openedWith(affordances: SignedOutAffordances, problem?: string) {
    const fixture = TestBed.createComponent(LoginForm);
    if (problem !== undefined) {
      fixture.componentRef.setInput('problem', problem);
    }
    TestBed.inject(HttpTestingController).expectOne('/api/session').flush(
      {
        type: 'urn:vauban:problem:session-required',
        detail: 'Sign in to continue.',
        status: 401,
        affordances,
      },
      { status: 401, statusText: 'Unauthorized' },
    );
    fixture.detectChanges();
    return fixture;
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

  it('offers the identity provider when the signed-out view does', () => {
    const fixture = openedWith({ signIn: SIGN_IN, signInWithProvider: WITH_PROVIDER });

    expect(providerButton(fixture)).toBeDefined();
  });

  it('offers no identity provider when the signed-out view offers none', () => {
    const fixture = openedWith({ signIn: SIGN_IN });

    expect(providerButton(fixture)).toBeUndefined();
  });

  it('sends the whole page to the provider sign-in it was offered', () => {
    const fixture = openedWith({
      signIn: SIGN_IN,
      signInWithProvider: { method: 'GET', href: '/api/session/provider?offered' },
    });

    providerButton(fixture)?.click();

    expect(page.assign).toHaveBeenCalledWith('/api/session/provider?offered');
  });

  it('says nothing went wrong when it was opened without a problem', () => {
    const fixture = openedWith({ signIn: SIGN_IN });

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
  ])('says in words why a provider sign-in was refused: %s', (kind, sentence) => {
    const fixture = openedWith({ signIn: SIGN_IN }, `urn:vauban:problem:${kind}`);

    expect(refusal(fixture)).toBe(sentence);
  });

  it('says only that signing in did not complete for a problem it does not know', () => {
    const fixture = openedWith({ signIn: SIGN_IN }, 'urn:vauban:problem:something-new');

    expect(refusal(fixture)).toBe('Signing in did not complete. Sign in again.');
  });

  it('never shows the problem it was given, whatever it carries', () => {
    const fixture = openedWith(
      { signIn: SIGN_IN },
      `<img src=x onerror=alert(1)>${'urn:vauban:problem:provider-name-taken'.repeat(100)}`,
    );

    expect(refusal(fixture)).toBe('Signing in did not complete. Sign in again.');
    expect((fixture.nativeElement as HTMLElement).querySelector('img')).toBeNull();
  });
});
