import { Clipboard } from '@angular/cdk/clipboard';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { Session } from '@core/session/session';
import { Enrolment } from '../enrolment.service';
import { PASSKEYS } from '@core/passkeys/passkeys';
import { SecondStep } from '../second-step.service';
import { EnrolmentForm } from './enrolment-form';
import { expectFocusedAndBusy, pressWhileBusy } from '@shared/sending.testing';

@Component({ template: '' })
class Screen {}

const UNAUTHORIZED = { status: 401, statusText: 'Unauthorized' };
const CREATED = { status: 201, statusText: 'Created' };

const SIGN_OUT = { method: 'DELETE', href: '/api/session' };
const ENROL_TOTP = { method: 'POST', href: '/api/session/enrolment/offered-totp' };
const ENROL_PASSKEY = { method: 'POST', href: '/api/session/enrolment/offered-passkey' };
const CONFIRM = { method: 'POST', href: '/api/session/enrolment/totp/0190/offered-confirmation' };
const FINISH = { method: 'POST', href: '/api/session/enrolment/passkey/offered-registration' };

const ENROLMENT_DUE = {
  type: 'urn:vauban:problem:second-factor-enrolment-required',
  detail: 'This install requires a second factor. Enrol one to finish signing in.',
  status: 401,
  affordances: { signOut: SIGN_OUT, enrolTotp: ENROL_TOTP, enrolPasskey: ENROL_PASSKEY },
};

const SIGNED_IN = {
  principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' },
  affordances: {
    secondFactors: { method: 'GET', href: '/api/second-factors' },
    tokens: { method: 'GET', href: '/api/tokens' },
    signOut: SIGN_OUT,
  },
};

const RECOVERY_CODES = Array.from({ length: 10 }, (_, index) => `code-${index}-abcd-efgh`);

const ENROLLED = { ...SIGNED_IN, recoveryCodes: RECOVERY_CODES };

const AWAITING_ITS_FIRST_CODE = {
  id: '0190c8f0-0000-7000-8000-00000000000f',
  secret: 'JBSWY3DPEHPK3PXP',
  uri: 'otpauth://totp/Vauban:alex?secret=JBSWY3DPEHPK3PXP&issuer=Vauban',
  confirm: CONFIRM,
};

describe('EnrolmentForm', () => {
  let passkeys: { get: ReturnType<typeof vi.fn>; create: ReturnType<typeof vi.fn> };
  let clipboard: { copy: ReturnType<typeof vi.fn> };
  let server: HttpTestingController;

  beforeEach(() => {
    passkeys = { get: vi.fn(), create: vi.fn() };
    clipboard = { copy: vi.fn().mockReturnValue(true) };
    TestBed.configureTestingModule({
      providers: [
        provideRouter([{ path: '**', component: Screen }]),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: PASSKEYS, useValue: passkeys },
        { provide: Clipboard, useValue: clipboard },
        SecondStep,
        Enrolment,
      ],
    });
    server = TestBed.inject(HttpTestingController);
  });

  afterEach(() => server.verify());

  async function opened(returnTo?: string): Promise<ComponentFixture<EnrolmentForm>> {
    const loading = TestBed.inject(Session).load();
    server.expectOne('/api/session').flush(ENROLMENT_DUE, UNAUTHORIZED);
    await loading;
    const fixture = TestBed.createComponent(EnrolmentForm);
    if (returnTo !== undefined) {
      fixture.componentRef.setInput('returnTo', returnTo);
    }
    fixture.detectChanges();
    return fixture;
  }

  function element(fixture: ComponentFixture<EnrolmentForm>) {
    return fixture.nativeElement as HTMLElement;
  }

  function button(fixture: ComponentFixture<EnrolmentForm>, name: string) {
    return Array.from(element(fixture).querySelectorAll('button')).find(
      (candidate) => candidate.textContent?.trim() === name,
    );
  }

  async function settled(fixture: ComponentFixture<EnrolmentForm>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  async function awaitingItsFirstCode(fixture: ComponentFixture<EnrolmentForm>) {
    button(fixture, 'Use an authenticator app')!.click();
    server
      .expectOne({ method: 'POST', url: ENROL_TOTP.href })
      .flush(AWAITING_ITS_FIRST_CODE, CREATED);
    await settled(fixture);
  }

  async function confirmed(fixture: ComponentFixture<EnrolmentForm>, code: string) {
    const field = element(fixture).querySelector<HTMLInputElement>('#enrolment-code')!;
    field.value = code;
    field.dispatchEvent(new Event('input'));
    field.closest('form')!.querySelector<HTMLButtonElement>('button[type="submit"]')!.click();
    await fixture.whenStable();
  }

  async function shownTheRecoveryCodes(fixture: ComponentFixture<EnrolmentForm>) {
    await awaitingItsFirstCode(fixture);
    await confirmed(fixture, '123456');
    server.expectOne(CONFIRM.href).flush(ENROLLED, CREATED);
    await settled(fixture);
  }

  async function continued(fixture: ComponentFixture<EnrolmentForm>) {
    button(fixture, 'Continue')!.click();
    await settled(fixture);
    server.expectOne({ method: 'GET', url: '/api' }).flush({ affordances: {} });
    await settled(fixture);
  }

  function shownCodes(fixture: ComponentFixture<EnrolmentForm>) {
    return Array.from(element(fixture).querySelectorAll('li')).map((item) =>
      item.textContent?.trim(),
    );
  }

  it('says what the server says is due, and offers both factors it can enrol', async () => {
    const fixture = await opened();

    expect(element(fixture).querySelector('h1')?.textContent).toContain('Set up a second factor');
    expect(element(fixture).textContent).toContain(ENROLMENT_DUE.detail);
    expect(button(fixture, 'Use an authenticator app')).toBeDefined();
    expect(button(fixture, 'Use a passkey')).toBeDefined();
  });

  it('puts focus on the first way to set up a second factor', async () => {
    const fixture = await opened();

    expect(document.activeElement).toBe(button(fixture, 'Use an authenticator app'));
  });

  it('puts focus in the code field once an authenticator app is chosen', async () => {
    const fixture = await opened();

    await awaitingItsFirstCode(fixture);

    expect(document.activeElement).toBe(element(fixture).querySelector('#enrolment-code'));
  });

  it('puts focus on the heading that introduces the recovery codes once they are shown', async () => {
    const fixture = await opened();

    await shownTheRecoveryCodes(fixture);

    expect(document.activeElement).toBe(element(fixture).querySelector('h1'));
    expect(document.activeElement?.textContent?.trim()).toBe('Save your recovery codes');
  });

  it('shows the secret and its URI for the authenticator app once enrolment begins', async () => {
    const fixture = await opened();

    await awaitingItsFirstCode(fixture);

    expect(element(fixture).textContent).toContain(AWAITING_ITS_FIRST_CODE.secret);
    expect(element(fixture).textContent).toContain(AWAITING_ITS_FIRST_CODE.uri);
    expect(element(fixture).querySelector('#enrolment-code')).not.toBeNull();
  });

  it('confirms the first code where the enrolment said, and stays pending until continued', async () => {
    const fixture = await opened();
    await awaitingItsFirstCode(fixture);

    await confirmed(fixture, '123456');
    const request = server.expectOne(CONFIRM.href);
    request.flush(ENROLLED, CREATED);
    await settled(fixture);

    expect(request.request.method).toBe('POST');
    expect(request.request.body).toEqual({ code: '123456' });
    expect(TestBed.inject(Session).state().status).toBe('pending');
  });

  it('shows the ten recovery codes the enrolment issued', async () => {
    const fixture = await opened();

    await shownTheRecoveryCodes(fixture);

    expect(element(fixture).querySelector('h1')?.textContent).toContain('Save your recovery codes');
    expect(shownCodes(fixture)).toEqual(RECOVERY_CODES);
  });

  it('copies the ten recovery codes, one per line, from a button that names them', async () => {
    const fixture = await opened();
    await shownTheRecoveryCodes(fixture);

    button(fixture, 'Copy the 10 recovery codes')!.click();
    fixture.detectChanges();

    expect(clipboard.copy).toHaveBeenCalledWith(RECOVERY_CODES.join('\n'));
    expect(element(fixture).querySelector('[role="status"]')?.textContent).toContain(
      'Copied the 10 recovery codes.',
    );
  });

  it('continues signed in as the session the server answered, without its codes', async () => {
    const fixture = await opened('/policies');
    await shownTheRecoveryCodes(fixture);

    await continued(fixture);

    expect(TestBed.inject(Session).state()).toEqual({ status: 'authenticated', view: SIGNED_IN });
    expect(TestBed.inject(Router).url).toBe('/policies');
  });

  it('shows the recovery codes no more once continued', async () => {
    const fixture = await opened();
    await shownTheRecoveryCodes(fixture);

    await continued(fixture);

    expect(element(fixture).textContent).not.toContain(RECOVERY_CODES[0]);
  });

  it('keeps no recovery code in web storage', async () => {
    const stored = vi.spyOn(Storage.prototype, 'setItem');
    const fixture = await opened();
    await shownTheRecoveryCodes(fixture);

    await continued(fixture);

    expect(stored).not.toHaveBeenCalled();
  });

  it('goes to the overview when the URL to return to names another origin', async () => {
    const fixture = await opened('//evil.example/');
    await shownTheRecoveryCodes(fixture);

    await continued(fixture);

    expect(TestBed.inject(Router).url).toBe('/');
  });

  it('keeps the focus on a busy button while confirming a first code, and sends nothing more when pressed again', async () => {
    const fixture = await opened();
    await awaitingItsFirstCode(fixture);
    const sending = button(fixture, 'Confirm')!;
    sending.focus();

    void confirmed(fixture, '123456');
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne(CONFIRM.href);
    expectFocusedAndBusy(sending);
  });

  it('keeps the focus on a busy button while beginning an authenticator app, and sends nothing more when pressed again', async () => {
    const fixture = await opened();
    const sending = button(fixture, 'Use an authenticator app')!;
    sending.focus();

    sending.click();
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne(ENROL_TOTP.href);
    expectFocusedAndBusy(sending);
  });

  it('keeps the focus on a busy button while enrolling a passkey, and sends nothing more when pressed again', async () => {
    const fixture = await opened();
    const sending = button(fixture, 'Use a passkey')!;
    sending.focus();

    sending.click();
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne(ENROL_PASSKEY.href);
    expectFocusedAndBusy(sending);
  });

  it('says beside the field why a first code was refused', async () => {
    const fixture = await opened();
    await awaitingItsFirstCode(fixture);

    await confirmed(fixture, '000000');
    server.expectOne(CONFIRM.href).flush(
      {
        type: 'urn:vauban:problem:totp-code-wrong',
        detail: 'The code is not right.',
        status: 422,
      },
      { status: 422, statusText: 'Unprocessable Content' },
    );
    await settled(fixture);

    const field = element(fixture).querySelector('#enrolment-code')!;
    expect(field.getAttribute('aria-invalid')).toBe('true');
    const describedBy = field.getAttribute('aria-describedby') ?? '';
    expect(
      element(fixture).querySelector(`#${describedBy.split(' ').pop()}`)?.textContent,
    ).toContain('The code is not right.');
    expect(TestBed.inject(Session).state().status).toBe('pending');
  });

  it('enrols a passkey with what the browser created, then shows the recovery codes', async () => {
    const fixture = await opened();
    const options = { publicKey: { challenge: 'Y2hhbGxlbmdl', rp: { id: 'localhost' } } };
    const credential = { id: 'credential', type: 'public-key' };
    passkeys.create.mockResolvedValue(credential);

    button(fixture, 'Use a passkey')!.click();
    server
      .expectOne({ method: 'POST', url: ENROL_PASSKEY.href })
      .flush({ options, finish: FINISH });
    await settled(fixture);
    const finished = server.expectOne({ method: 'POST', url: FINISH.href });
    finished.flush(ENROLLED, CREATED);
    await settled(fixture);

    expect(passkeys.create).toHaveBeenCalledWith(options);
    expect(finished.request.body).toEqual(credential);
    expect(shownCodes(fixture)).toEqual(RECOVERY_CODES);
  });

  it('says the passkey did not answer when the browser refused to create one', async () => {
    const fixture = await opened();
    passkeys.create.mockRejectedValue(new DOMException('cancelled', 'NotAllowedError'));

    button(fixture, 'Use a passkey')!.click();
    server.expectOne(ENROL_PASSKEY.href).flush({ options: { publicKey: {} }, finish: FINISH });
    await settled(fixture);

    expect(element(fixture).querySelector('[role="alert"]')?.textContent).toContain(
      'The passkey did not answer.',
    );
  });

  it('signs out once while it waits, and says so on its button', async () => {
    const fixture = await opened();

    button(fixture, 'Sign out')!.click();
    await settled(fixture);
    pressWhileBusy(button(fixture, 'Sign out'));

    server.expectOne({ method: 'DELETE', url: SIGN_OUT.href });
  });

  it('signs out as the server offered', async () => {
    const fixture = await opened();

    button(fixture, 'Sign out')!.click();
    server.expectOne({ method: 'DELETE', url: SIGN_OUT.href }).flush(null, {
      status: 204,
      statusText: 'No Content',
    });
    await settled(fixture);
    server.expectOne('/api/session').flush(
      {
        type: 'urn:vauban:problem:session-required',
        detail: 'Sign in to continue.',
        status: 401,
        affordances: { signIn: { method: 'POST', href: '/api/session' } },
      },
      UNAUTHORIZED,
    );
    await settled(fixture);

    expect(TestBed.inject(Session).state().status).toBe('anonymous');
  });
});
