import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { Session } from '@core/session/session';
import { SignupForm } from './signup-form';
import { expectFocusedAndBusy } from '@shared/sending.testing';

const SIGN_UP = { method: 'POST', href: '/api/sign-up-requests' };
const PASSWORD = 'violet tractor mumbles quietly';

const ACCEPTED = { status: 202, statusText: 'Accepted' };
const UNAUTHORIZED = { status: 401, statusText: 'Unauthorized' };
const FORBIDDEN = { status: 403, statusText: 'Forbidden' };
const UNPROCESSABLE = { status: 422, statusText: 'Unprocessable Content' };
const TOO_MANY = { status: 429, statusText: 'Too Many Requests' };

describe('SignupForm', () => {
  let server: HttpTestingController;

  async function signedOutWith(affordances: object) {
    TestBed.configureTestingModule({
      providers: [provideRouter([]), provideHttpClient(), provideHttpClientTesting()],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(Session).load();
    server.expectOne('/api/session').flush(
      {
        type: 'urn:vauban:problem:session-required',
        detail: 'Sign in to continue.',
        status: 401,
        affordances: { signIn: { method: 'POST', href: '/api/session' }, ...affordances },
      },
      UNAUTHORIZED,
    );
    await loading;
  }

  afterEach(() => server.verify());

  async function opened(affordances: object = { signUp: SIGN_UP }) {
    await signedOutWith(affordances);
    const fixture = TestBed.createComponent(SignupForm);
    fixture.detectChanges();
    return fixture;
  }

  function element(fixture: ComponentFixture<SignupForm>) {
    return fixture.nativeElement as HTMLElement;
  }

  function text(fixture: ComponentFixture<SignupForm>) {
    return (element(fixture).textContent ?? '').replace(/\s+/g, ' ');
  }

  function type(fixture: ComponentFixture<SignupForm>, id: string, value: string) {
    const field = element(fixture).querySelector<HTMLInputElement>(`#${id}`)!;
    field.value = value;
    field.dispatchEvent(new Event('input'));
  }

  async function asked(fixture: ComponentFixture<SignupForm>) {
    type(fixture, 'sign-up-name', 'jordan');
    type(fixture, 'sign-up-password', PASSWORD);
    element(fixture).querySelector<HTMLButtonElement>('button[type="submit"]')!.click();
    await settled(fixture);
    return server.expectOne({ method: 'POST', url: SIGN_UP.href });
  }

  function field(fixture: ComponentFixture<SignupForm>, id: string) {
    return element(fixture).querySelector<HTMLInputElement>(`#${id}`)!;
  }

  function description(fixture: ComponentFixture<SignupForm>, id: string) {
    return (field(fixture, id).getAttribute('aria-describedby') ?? '')
      .split(' ')
      .filter(Boolean)
      .map((described) => element(fixture).querySelector(`#${described}`)?.textContent ?? '')
      .join(' ')
      .replace(/\s+/g, ' ');
  }

  async function settled(fixture: ComponentFixture<SignupForm>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  it('asks only for a name and a password, and states the password policy', async () => {
    const fixture = await opened();

    const fields = Array.from(element(fixture).querySelectorAll('input')).map((input) => input.id);
    expect(fields).toEqual(['sign-up-name', 'sign-up-password']);
    expect(text(fixture)).toContain('At least 15 characters');
    expect(text(fixture)).not.toContain('GitHub');
  });

  it('keeps the focus on a busy button while asking for an account, and sends nothing more when pressed again', async () => {
    const fixture = await opened();
    const button = element(fixture).querySelector<HTMLButtonElement>('button[type="submit"]')!;
    button.focus();

    await asked(fixture);
    button.click();
    await settled(fixture);
    expectFocusedAndBusy(button);
  });

  it('says an administrator approves each request before you can sign in', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain(
      'An administrator approves each request before you can sign in.',
    );
  });

  it('reads Asking… while the request is sent', async () => {
    const fixture = await opened();

    const request = await asked(fixture);

    const submit = element(fixture).querySelector<HTMLButtonElement>('button[type="submit"]')!;
    expect(submit.textContent?.trim()).toBe('Asking…');
    request.flush(null, ACCEPTED);
    await settled(fixture);
  });

  it('files the request the server offers, and says an administrator approves it', async () => {
    const fixture = await opened();

    const request = await asked(fixture);
    request.flush(null, ACCEPTED);
    await settled(fixture);

    expect(request.request.body).toEqual({ name: 'jordan', password: PASSWORD });
    expect(element(fixture).querySelector('[role="status"]')?.textContent).toContain(
      'An administrator approves it',
    );
  });

  it('says why a password is refused, with what the estimator suggests', async () => {
    const fixture = await opened();

    (await asked(fixture)).flush(
      {
        type: 'urn:vauban:problem:password-guessable',
        detail: 'This password is too easy to guess.',
        status: 422,
        suggestions: ['Add another word or two.'],
      },
      UNPROCESSABLE,
    );
    await settled(fixture);

    const refusal = element(fixture).querySelector('[role="alert"]')?.textContent ?? '';
    expect(refusal).toContain('This password is too easy to guess.');
    expect(refusal).toContain('Add another word or two.');
  });

  it('states what a name may hold before anything is typed', async () => {
    const fixture = await opened();

    expect(description(fixture, 'sign-up-name')).toContain(
      'Lowercase letters, digits, dots, underscores and hyphens, starting with a letter or a digit.',
    );
  });

  it('marks a refused name invalid and describes the name with the refusal', async () => {
    const fixture = await opened();

    (await asked(fixture)).flush(
      {
        type: 'urn:vauban:problem:name-invalid',
        detail: 'A name uses only lowercase letters, digits, dots, underscores and hyphens.',
        status: 422,
        suggestions: [],
      },
      UNPROCESSABLE,
    );
    await settled(fixture);

    expect(field(fixture, 'sign-up-name').getAttribute('aria-invalid')).toBe('true');
    expect(description(fixture, 'sign-up-name')).toContain('A name uses only lowercase letters');
    expect(field(fixture, 'sign-up-password').getAttribute('aria-invalid')).not.toBe('true');
  });

  it('marks a refused password invalid and describes the password with the refusal', async () => {
    const fixture = await opened();

    (await asked(fixture)).flush(
      {
        type: 'urn:vauban:problem:password-guessable',
        detail: 'This password would be among the first an attacker tries.',
        status: 422,
        suggestions: ['Add another word or two.'],
      },
      UNPROCESSABLE,
    );
    await settled(fixture);

    expect(field(fixture, 'sign-up-password').getAttribute('aria-invalid')).toBe('true');
    expect(description(fixture, 'sign-up-password')).toContain(
      'This password would be among the first an attacker tries.',
    );
    expect(description(fixture, 'sign-up-password')).toContain('Add another word or two.');
    expect(field(fixture, 'sign-up-name').getAttribute('aria-invalid')).not.toBe('true');
  });

  it('marks neither field invalid for a refusal about neither', async () => {
    const fixture = await opened();

    (await asked(fixture)).flush(
      {
        type: 'urn:vauban:problem:sign-up-throttled',
        detail: 'Too many requests from here. Try again tomorrow.',
        status: 429,
      },
      TOO_MANY,
    );
    await settled(fixture);

    expect(field(fixture, 'sign-up-name').getAttribute('aria-invalid')).not.toBe('true');
    expect(field(fixture, 'sign-up-password').getAttribute('aria-invalid')).not.toBe('true');
  });

  it('says sign-up is closed when the server answers so', async () => {
    const fixture = await opened();

    (await asked(fixture)).flush(
      { type: 'urn:vauban:problem:sign-up-closed', detail: 'Sign-up is closed.', status: 403 },
      FORBIDDEN,
    );
    await settled(fixture);

    expect(element(fixture).querySelector('[role="alert"]')?.textContent).toContain(
      'Sign-up is closed.',
    );
  });

  it('says to wait when the server holds back further requests', async () => {
    const fixture = await opened();

    (await asked(fixture)).flush(
      {
        type: 'urn:vauban:problem:sign-up-throttled',
        detail: 'Too many requests from here. Try again tomorrow.',
        status: 429,
      },
      TOO_MANY,
    );
    await settled(fixture);

    expect(element(fixture).querySelector('[role="alert"]')?.textContent).toContain(
      'Too many requests from here. Try again tomorrow.',
    );
  });

  it('says sign-up is not open when the server offers none', async () => {
    const fixture = await opened({});

    expect(element(fixture).querySelector('form')).toBeNull();
    expect(text(fixture)).toContain('Sign-up is not open on this install.');
  });

  it('lets the person show the password they are choosing', async () => {
    const fixture = await opened();

    element(fixture)
      .querySelector<HTMLButtonElement>('button[aria-controls="sign-up-password"]')!
      .click();
    fixture.detectChanges();

    expect(element(fixture).querySelector<HTMLInputElement>('#sign-up-password')!.type).toBe(
      'text',
    );
  });
});
