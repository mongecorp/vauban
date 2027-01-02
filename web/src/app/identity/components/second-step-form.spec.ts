import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { Session } from '@core/session/session';
import { PASSKEYS } from '@core/passkeys/passkeys';
import { SecondStep } from '../second-step.service';
import { SecondStepForm } from './second-step-form';
import { expectFocusedAndBusy, pressWhileBusy } from '@shared/sending.testing';

type SecondFactorAffordances = components['schemas']['SecondFactorAffordances'];

@Component({ template: '' })
class Screen {}

const UNAUTHORIZED = { status: 401, statusText: 'Unauthorized' };
const CREATED = { status: 201, statusText: 'Created' };
const PRINCIPALS = { method: 'GET', href: '/api/principals' };

const SIGN_OUT = { method: 'DELETE', href: '/api/session' };
const USE_RECOVERY_CODE = { method: 'POST', href: '/api/session/offered-recovery-code' };
const VERIFY_TOTP = { method: 'POST', href: '/api/session/offered-totp' };
const USE_PASSKEY = { method: 'POST', href: '/api/session/offered-passkey-challenge' };

const SIGNED_IN = {
  principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' },
  affordances: {
    secondFactors: { method: 'GET', href: '/api/second-factors' },
    tokens: { method: 'GET', href: '/api/tokens' },
    signOut: SIGN_OUT,
  },
};

const SIGNED_OUT = {
  type: 'urn:vauban:problem:session-required',
  detail: 'Sign in to continue.',
  status: 401,
  affordances: { signIn: { method: 'POST', href: '/api/session' } },
};

function due(affordances: Partial<SecondFactorAffordances> = {}) {
  return {
    type: 'urn:vauban:problem:second-factor-required',
    detail: 'Prove your second factor, or type a recovery code, to finish signing in.',
    status: 401,
    affordances: { signOut: SIGN_OUT, useRecoveryCode: USE_RECOVERY_CODE, ...affordances },
  };
}

const WRONG_CODE = {
  type: 'urn:vauban:problem:second-factor-refused',
  detail: 'The code is not right.',
  status: 401,
};

describe('SecondStepForm', () => {
  let passkeys: { get: ReturnType<typeof vi.fn>; create: ReturnType<typeof vi.fn> };
  let server: HttpTestingController;

  beforeEach(() => {
    passkeys = { get: vi.fn(), create: vi.fn() };
    TestBed.configureTestingModule({
      providers: [
        provideRouter([{ path: '**', component: Screen }]),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: PASSKEYS, useValue: passkeys },
        SecondStep,
      ],
    });
    server = TestBed.inject(HttpTestingController);
  });

  afterEach(() => server.verify());

  async function openedWith(
    affordances: Partial<SecondFactorAffordances>,
    returnTo?: string,
  ): Promise<ComponentFixture<SecondStepForm>> {
    const loading = TestBed.inject(Session).load();
    server.expectOne('/api/session').flush(due(affordances), UNAUTHORIZED);
    await loading;
    const fixture = TestBed.createComponent(SecondStepForm);
    if (returnTo !== undefined) {
      fixture.componentRef.setInput('returnTo', returnTo);
    }
    fixture.detectChanges();
    return fixture;
  }

  function element(fixture: ComponentFixture<SecondStepForm>) {
    return fixture.nativeElement as HTMLElement;
  }

  function button(fixture: ComponentFixture<SecondStepForm>, name: string) {
    return Array.from(element(fixture).querySelectorAll('button')).find(
      (candidate) => candidate.textContent?.trim() === name,
    );
  }

  async function typed(fixture: ComponentFixture<SecondStepForm>, id: string, value: string) {
    const field = element(fixture).querySelector<HTMLInputElement>(`#${id}`)!;
    field.value = value;
    field.dispatchEvent(new Event('input'));
    field.dispatchEvent(new Event('blur'));
    fixture.detectChanges();
  }

  async function submitted(fixture: ComponentFixture<SecondStepForm>, id: string, value: string) {
    await typed(fixture, id, value);
    element(fixture)
      .querySelector<HTMLInputElement>(`#${id}`)!
      .closest('form')!
      .querySelector<HTMLButtonElement>('button[type="submit"]')!
      .click();
    await fixture.whenStable();
  }

  async function settled(fixture: ComponentFixture<SecondStepForm>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  async function homeAnswered(fixture: ComponentFixture<SecondStepForm>) {
    server.expectOne({ method: 'GET', url: '/api' }).flush({ affordances: {} });
    await settled(fixture);
  }

  function describedError(fixture: ComponentFixture<SecondStepForm>, id: string) {
    const field = element(fixture).querySelector(`#${id}`)!;
    const describedBy = field.getAttribute('aria-describedby') ?? '';
    return describedBy
      .split(' ')
      .map((reference) => element(fixture).querySelector(`#${reference}`)?.textContent?.trim())
      .filter((text) => !!text)
      .join(' ');
  }

  it('says what the server says is due', async () => {
    const fixture = await openedWith({});

    expect(element(fixture).querySelector('h1')?.textContent).toContain('Finish signing in');
    expect(element(fixture).textContent).toContain(
      'Prove your second factor, or type a recovery code, to finish signing in.',
    );
  });

  it('keeps the focus on a busy button while proving a code, and sends nothing more when pressed again', async () => {
    const fixture = await openedWith({ verifyTotp: VERIFY_TOTP });
    const sending = button(fixture, 'Verify')!;
    sending.focus();

    void submitted(fixture, 'code', '123456');
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne(VERIFY_TOTP.href);
    expectFocusedAndBusy(sending);
  });

  it('keeps the focus on a busy button while using a recovery code, and sends nothing more when pressed again', async () => {
    const fixture = await openedWith({});
    const sending = button(fixture, 'Use recovery code')!;
    sending.focus();

    void submitted(fixture, 'recovery-code', '676n-m8mg-6vjf-c36k');
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne(USE_RECOVERY_CODE.href);
    expectFocusedAndBusy(sending);
  });

  it('keeps the focus on a busy button while proving a passkey, and sends nothing more when pressed again', async () => {
    const fixture = await openedWith({ usePasskey: USE_PASSKEY });
    const sending = button(fixture, 'Use a passkey')!;
    sending.focus();

    sending.click();
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne(USE_PASSKEY.href);
    expectFocusedAndBusy(sending);
  });

  it('asks for a code only when the server offers to verify one', async () => {
    const offered = await openedWith({ verifyTotp: VERIFY_TOTP });

    expect(element(offered).querySelector('#code')).not.toBeNull();
  });

  it('puts focus in the code field when it asks for a code', async () => {
    const fixture = await openedWith({ verifyTotp: VERIFY_TOTP });
    await fixture.whenStable();

    expect(document.activeElement).toBe(element(fixture).querySelector('#code'));
  });

  it('puts focus on the passkey when the server offers one and asks for no code', async () => {
    const fixture = await openedWith({ usePasskey: USE_PASSKEY });
    await fixture.whenStable();

    expect(document.activeElement).toBe(button(fixture, 'Use a passkey'));
  });

  it('puts focus in the recovery code field when it offers nothing else', async () => {
    const fixture = await openedWith({});
    await fixture.whenStable();

    expect(document.activeElement).toBe(element(fixture).querySelector('#recovery-code'));
  });

  it('asks for no code when the server offers none', async () => {
    const fixture = await openedWith({});

    expect(element(fixture).querySelector('#code')).toBeNull();
  });

  it('always asks for a recovery code', async () => {
    const fixture = await openedWith({});

    expect(element(fixture).querySelector('#recovery-code')).not.toBeNull();
  });

  it('offers a passkey only when the server does', async () => {
    const offered = await openedWith({ usePasskey: USE_PASSKEY });

    expect(button(offered, 'Use a passkey')).toBeDefined();
  });

  it('offers no passkey when the server offers none', async () => {
    const fixture = await openedWith({});

    expect(button(fixture, 'Use a passkey')).toBeUndefined();
  });

  it('says a code is six digits once the field is left', async () => {
    const fixture = await openedWith({ verifyTotp: VERIFY_TOTP });

    await typed(fixture, 'code', '12345');

    expect(describedError(fixture, 'code')).toContain('The code is six digits.');
  });

  it('verifies the code where the server offered, and returns to the URL it was on', async () => {
    const fixture = await openedWith({ verifyTotp: VERIFY_TOTP }, '/findings?severity=high');

    await submitted(fixture, 'code', '123456');
    const request = server.expectOne(VERIFY_TOTP.href);
    request.flush(SIGNED_IN, CREATED);
    await settled(fixture);
    await homeAnswered(fixture);

    expect(request.request.method).toBe('POST');
    expect(request.request.body).toEqual({ code: '123456' });
    expect(TestBed.inject(Session).state()).toEqual({ status: 'authenticated', view: SIGNED_IN });
    expect(TestBed.inject(Router).url).toBe('/findings?severity=high');
  });

  it('offers what the home offers the person once the second step signed them in', async () => {
    const fixture = await openedWith({ verifyTotp: VERIFY_TOTP });

    await submitted(fixture, 'code', '123456');
    server.expectOne(VERIFY_TOTP.href).flush(SIGNED_IN, CREATED);
    await settled(fixture);
    server
      .expectOne({ method: 'GET', url: '/api' })
      .flush({ affordances: { principals: PRINCIPALS } });
    await settled(fixture);

    expect(TestBed.inject(ApiHome).affordances()).toEqual({ principals: PRINCIPALS });
  });

  it('goes to the overview when the URL to return to names another origin', async () => {
    const fixture = await openedWith({ verifyTotp: VERIFY_TOTP }, '//evil.example/');

    await submitted(fixture, 'code', '123456');
    server.expectOne(VERIFY_TOTP.href).flush(SIGNED_IN, CREATED);
    await settled(fixture);
    await homeAnswered(fixture);

    expect(TestBed.inject(Router).url).toBe('/');
  });

  it('signs in with a recovery code where the server offered', async () => {
    const fixture = await openedWith({});

    await submitted(fixture, 'recovery-code', 'abcd-efgh-ijkm-npqr');
    const request = server.expectOne(USE_RECOVERY_CODE.href);
    request.flush(SIGNED_IN, CREATED);
    await settled(fixture);
    await homeAnswered(fixture);

    expect(request.request.body).toEqual({ code: 'abcd-efgh-ijkm-npqr' });
    expect(TestBed.inject(Router).url).toBe('/');
  });

  it('says beside the field why a code was refused, and stays pending', async () => {
    const fixture = await openedWith({ verifyTotp: VERIFY_TOTP });

    await submitted(fixture, 'code', '000000');
    server.expectOne(VERIFY_TOTP.href).flush(WRONG_CODE, UNAUTHORIZED);
    await settled(fixture);
    server.expectOne('/api/session').flush(due({ verifyTotp: VERIFY_TOTP }), UNAUTHORIZED);
    await settled(fixture);

    expect(describedError(fixture, 'code')).toContain('The code is not right.');
    expect(TestBed.inject(Session).state().status).toBe('pending');
    expect(TestBed.inject(Router).url).toBe('/');
  });

  it('is anonymous again when the pending session ended under the step', async () => {
    const fixture = await openedWith({ verifyTotp: VERIFY_TOTP });

    await submitted(fixture, 'code', '123456');
    server.expectOne(VERIFY_TOTP.href).flush(SIGNED_OUT, UNAUTHORIZED);
    await settled(fixture);
    server.expectOne('/api/session').flush(SIGNED_OUT, UNAUTHORIZED);
    await settled(fixture);

    expect(TestBed.inject(Session).state()).toEqual({ status: 'anonymous', view: SIGNED_OUT });
  });

  it('keeps why the step was throttled once the pending session has ended', async () => {
    const fixture = await openedWith({ verifyTotp: VERIFY_TOTP });

    await submitted(fixture, 'code', '123456');
    server.expectOne(VERIFY_TOTP.href).flush(
      {
        type: 'urn:vauban:problem:sign-in-throttled',
        detail: 'Too many attempts. Wait before trying again.',
        status: 429,
      },
      { status: 429, statusText: 'Too Many Requests' },
    );
    await settled(fixture);
    server.expectOne('/api/session').flush(SIGNED_OUT, UNAUTHORIZED);
    await settled(fixture);

    expect(TestBed.inject(SecondStep).ended()).toBe('Too many attempts. Wait before trying again.');
  });

  it('answers the passkey challenge with what the passkey said, and signs in', async () => {
    const fixture = await openedWith({ usePasskey: USE_PASSKEY });
    const options = { publicKey: { challenge: 'Y2hhbGxlbmdl', rpId: 'localhost' } };
    const assertion = { id: 'credential', type: 'public-key' };
    passkeys.get.mockResolvedValue(assertion);

    button(fixture, 'Use a passkey')!.click();
    server
      .expectOne({ method: 'POST', url: USE_PASSKEY.href })
      .flush({ options, verify: { method: 'POST', href: '/api/session/offered-passkey' } });
    await settled(fixture);
    const answer = server.expectOne({ method: 'POST', url: '/api/session/offered-passkey' });
    answer.flush(SIGNED_IN, CREATED);
    await settled(fixture);
    await homeAnswered(fixture);

    expect(passkeys.get).toHaveBeenCalledWith(options);
    expect(answer.request.body).toEqual(assertion);
    expect(TestBed.inject(Router).url).toBe('/');
  });

  it('says where a passkey works when it did not answer, and stays pending', async () => {
    const fixture = await openedWith({ usePasskey: USE_PASSKEY });
    passkeys.get.mockRejectedValue(new DOMException('cancelled', 'NotAllowedError'));

    button(fixture, 'Use a passkey')!.click();
    server.expectOne(USE_PASSKEY.href).flush({
      options: { publicKey: {} },
      verify: { method: 'POST', href: '/api/session/offered-passkey' },
    });
    await settled(fixture);

    expect(element(fixture).querySelector('[role="alert"]')?.textContent).toContain(
      'The passkey did not answer. It works only at the address where it was added.',
    );
    expect(TestBed.inject(Session).state().status).toBe('pending');
  });

  it('signs out once while it waits, and says so on its button', async () => {
    const fixture = await openedWith({});

    button(fixture, 'Sign out')!.click();
    await settled(fixture);
    pressWhileBusy(button(fixture, 'Sign out'));

    server.expectOne({ method: 'DELETE', url: SIGN_OUT.href });
  });

  it('signs out as the server offered', async () => {
    const fixture = await openedWith({});

    button(fixture, 'Sign out')!.click();
    server.expectOne({ method: 'DELETE', url: SIGN_OUT.href }).flush(null, {
      status: 204,
      statusText: 'No Content',
    });
    await settled(fixture);
    server.expectOne('/api/session').flush(SIGNED_OUT, UNAUTHORIZED);
    await settled(fixture);

    expect(TestBed.inject(Session).state().status).toBe('anonymous');
  });
});
