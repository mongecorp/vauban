import { Clipboard } from '@angular/cdk/clipboard';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { PASSKEYS } from '@core/passkeys/passkeys';
import { Session } from '@core/session/session';
import { SecondFactors } from './second-factors';
import { expectFocusedAndBusy, pressWhileBusy } from '@shared/sending.testing';
import { dismissToasts, toasted } from '@core/toasts/toasts.testing';

const SECOND_FACTORS = { method: 'GET', href: '/api/second-factors/offered' };

const SIGNED_IN = {
  principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' },
  affordances: {
    secondFactors: SECOND_FACTORS,
    signOut: { method: 'DELETE', href: '/api/session' },
  },
};

const PHONE = {
  id: '0190c8f0-0000-7000-8000-0000000000a1',
  name: 'Phone',
  enrolledAt: 1787129520,
  rename: { method: 'PUT', href: '/offered/totp/a1/name' },
  remove: { method: 'DELETE', href: '/offered/totp/a1' },
};

const UNNAMED_PASSKEY = {
  id: '0190c8f0-0000-7000-8000-0000000000b1',
  name: null,
  enrolledAt: 1795190700,
  rename: { method: 'PUT', href: '/offered/passkeys/b1/name' },
  remove: { method: 'DELETE', href: '/offered/passkeys/b1' },
};

const LAPTOP = {
  id: '0190c8f0-0000-7000-8000-0000000000a2',
  name: null,
  enrolledAt: 1795190800,
  rename: { method: 'PUT', href: '/offered/totp/a2/name' },
  remove: { method: 'DELETE', href: '/offered/totp/a2' },
};

const SECURITY_KEY = {
  id: '0190c8f0-0000-7000-8000-0000000000b2',
  name: null,
  enrolledAt: 1795190900,
  rename: { method: 'PUT', href: '/offered/passkeys/b2/name' },
  remove: { method: 'DELETE', href: '/offered/passkeys/b2' },
};

const ISSUE_RECOVERY_CODES = { method: 'POST', href: '/offered/recovery-codes' };

const FACTORS = {
  totp: [PHONE],
  enrolTotp: { method: 'POST', href: '/offered/totp' },
  passkeys: [UNNAMED_PASSKEY],
  enrolPasskey: { method: 'POST', href: '/offered/passkeys' },
  recoveryCodesLeft: 8,
  issueRecoveryCodes: ISSUE_RECOVERY_CODES,
};

const NEW_RECOVERY_CODES = [
  '676n-m8mg-6vjf-c36k',
  'aedc-nrb7-w6nq-u9af',
  '7t4f-swqu-beg3-gu2e',
  'bapp-d823-4ent-xfvx',
  'a4hi-rgad-79mn-6ni4',
  '2h34-patv-bpm3-gcjp',
  '6sax-u2ee-fpra-zz7i',
  '8i2m-jvqr-nkn2-8f4d',
  'ggcs-r3s4-9ume-iq8e',
  'tppb-et46-rdcm-uzif',
];

const PROVE_WITH_PASSKEY = { method: 'POST', href: '/offered/passkey-proof-challenge' };
const PROVE_WITH_CODE = { method: 'POST', href: '/offered/session-proof' };

function proofRequired(affordances: object) {
  return {
    type: 'urn:vauban:problem:second-factor-proof-required',
    detail: 'Type the code your authenticator shows now to confirm this change.',
    status: 403,
    affordances,
  };
}

const OK = { status: 200, statusText: 'OK' };
const CREATED = { status: 201, statusText: 'Created' };
const NO_CONTENT = { status: 204, statusText: 'No Content' };
const FORBIDDEN = { status: 403, statusText: 'Forbidden' };
const CONFLICT = { status: 409, statusText: 'Conflict' };

describe('SecondFactors', () => {
  let passkeys: { get: ReturnType<typeof vi.fn>; create: ReturnType<typeof vi.fn> };
  let clipboard: { copy: ReturnType<typeof vi.fn> };
  let server: HttpTestingController;

  beforeEach(() => dismissToasts());

  beforeEach(async () => {
    passkeys = { get: vi.fn(), create: vi.fn() };
    clipboard = { copy: vi.fn().mockReturnValue(true) };
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: PASSKEYS, useValue: passkeys },
        { provide: Clipboard, useValue: clipboard },
      ],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(Session).load();
    server.expectOne('/api/session').flush(SIGNED_IN);
    await loading;
  });

  afterEach(() => server.verify());

  async function opened(factors: object = FACTORS) {
    const fixture = TestBed.createComponent(SecondFactors);
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: SECOND_FACTORS.href }).flush(factors, OK);
    await settled(fixture);
    return fixture;
  }

  async function settled(fixture: ComponentFixture<SecondFactors>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  function text(fixture: ComponentFixture<SecondFactors>) {
    return (fixture.nativeElement as HTMLElement).textContent ?? '';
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

  function answer(request: { method: string; url: string }, body: object | null, status: object) {
    const sent = server.expectOne(request);
    sent.flush(body, status);
    return sent.request.body;
  }

  async function reread(fixture: ComponentFixture<SecondFactors>, factors: object) {
    answer({ method: 'GET', url: SECOND_FACTORS.href }, factors, OK);
    await settled(fixture);
  }

  async function sessionReread(fixture: ComponentFixture<SecondFactors>) {
    answer({ method: 'GET', url: '/api/session' }, SIGNED_IN, OK);
    await settled(fixture);
  }

  function codesShown(fixture: ComponentFixture<SecondFactors>) {
    return Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('ol li')).map(
      (item) => item.textContent?.trim(),
    );
  }

  function codesStatement() {
    return Array.from(document.querySelectorAll('#recovery-codes ~ div p')).find((said) =>
      said.textContent?.includes('shown once, here, now'),
    );
  }

  async function confirmedRemoval(fixture: ComponentFixture<SecondFactors>) {
    control('Remove Phone…')!.click();
    await settled(fixture);
    control('Remove')!.click();
  }

  function dialog() {
    return document.querySelector('[role="dialog"]');
  }

  it('lists each factor by its name, or its kind when it has none, with when it was enrolled', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('Phone');
    expect(text(fixture)).toContain('enrolled 2026-08-19 08:52 UTC');
    expect(text(fixture)).toContain('Passkey');
    expect(text(fixture)).toContain('enrolled 2026-11-20 16:05 UTC');
  });

  it('counts the recovery codes left', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('8 of 10 left');
  });

  it('adds an authenticator app as offered, named by the person', async () => {
    const fixture = await opened();

    control('Add an authenticator app')!.click();
    answer(
      { method: 'POST', url: '/offered/totp' },
      {
        id: LAPTOP.id,
        secret: 'JBSWY3DPEHPK3PXP',
        uri: 'otpauth://totp/Vauban:alex?secret=JBSWY3DPEHPK3PXP&issuer=Vauban',
        confirm: { method: 'POST', href: '/offered/totp/a2/confirmation' },
      },
      CREATED,
    );
    await settled(fixture);
    expect(dialog()?.textContent).toContain('JBSWY3DPEHPK3PXP');
    type('Name of the authenticator app (required)', 'Laptop');
    type('Code from your authenticator app (required)', '123456');
    control('Confirm')!.click();
    await settled(fixture);
    const confirmation = answer(
      { method: 'POST', url: '/offered/totp/a2/confirmation' },
      null,
      NO_CONTENT,
    );
    await settled(fixture);
    await reread(fixture, { ...FACTORS, totp: [PHONE, LAPTOP] });
    const naming = answer({ method: 'PUT', url: LAPTOP.rename.href }, null, NO_CONTENT);
    await settled(fixture);
    await reread(fixture, { ...FACTORS, totp: [PHONE, { ...LAPTOP, name: 'Laptop' }] });
    await sessionReread(fixture);

    expect(confirmation).toEqual({ code: '123456' });
    expect(naming).toEqual({ name: 'Laptop' });
    expect(text(fixture)).toContain('Laptop');
  });

  it('keeps the focus on a busy button while confirming an authenticator app, and sends nothing more when pressed again', async () => {
    const fixture = await opened();
    control('Add an authenticator app')!.click();
    answer(
      { method: 'POST', url: '/offered/totp' },
      {
        id: LAPTOP.id,
        secret: 'JBSWY3DPEHPK3PXP',
        uri: 'otpauth://totp/Vauban:alex?secret=JBSWY3DPEHPK3PXP&issuer=Vauban',
        confirm: { method: 'POST', href: '/offered/totp/a2/confirmation' },
      },
      CREATED,
    );
    await settled(fixture);
    type('Name of the authenticator app (required)', 'Laptop');
    type('Code from your authenticator app (required)', '123456');
    const sending = control('Confirm')!;
    sending.focus();

    sending.click();
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne({ method: 'POST', url: '/offered/totp/a2/confirmation' });
    expectFocusedAndBusy(sending);
  });

  it('keeps the focus on a busy button while beginning an authenticator app, and sends nothing more when pressed again', async () => {
    const fixture = await opened();
    const sending = control('Add an authenticator app')!;
    sending.focus();

    sending.click();
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne({ method: 'POST', url: '/offered/totp' });
    expectFocusedAndBusy(sending);
  });

  /** Names an authenticator app being added, and sends its first code. */
  async function sentAFirstCode(fixture: ComponentFixture<SecondFactors>) {
    control('Add an authenticator app')!.click();
    answer(
      { method: 'POST', url: '/offered/totp' },
      {
        id: LAPTOP.id,
        secret: 'JBSWY3DPEHPK3PXP',
        uri: 'otpauth://totp/Vauban:alex?secret=JBSWY3DPEHPK3PXP&issuer=Vauban',
        confirm: { method: 'POST', href: '/offered/totp/a2/confirmation' },
      },
      CREATED,
    );
    await settled(fixture);
    type('Name of the authenticator app (required)', 'Laptop');
    type('Code from your authenticator app (required)', '123456');
    control('Confirm')!.click();
    await settled(fixture);
  }

  /** Adds an authenticator app whose first code the server refuses with `problem`. */
  async function refusedItsFirstCode(
    fixture: ComponentFixture<SecondFactors>,
    problem: { type: string; detail: string; status: number },
  ) {
    await sentAFirstCode(fixture);
    answer({ method: 'POST', url: '/offered/totp/a2/confirmation' }, problem, {
      status: problem.status,
      statusText: 'Refused',
    });
    await settled(fixture);
    return document.querySelector<HTMLInputElement>('#totp-code')!;
  }

  it('tells a wrong first code beside its field, which is invalid and described by it', async () => {
    const fixture = await opened();

    const field = await refusedItsFirstCode(fixture, {
      type: 'urn:vauban:problem:totp-code-wrong',
      detail: 'The code is not right. Type the one the authenticator shows now.',
      status: 422,
    });

    expect(field.getAttribute('aria-invalid')).toBe('true');
    expect(
      document.getElementById(field.getAttribute('aria-describedby') ?? '')?.textContent?.trim(),
    ).toBe('The code is not right. Type the one the authenticator shows now.');
    expect(document.querySelectorAll('[role="alert"]')).toHaveLength(1);
    expect(text(fixture)).not.toContain('urn:vauban:problem:totp-code-wrong');
    expect(control('Copy error code')).toBeUndefined();
  });

  it('tells a refusal that is not about the first code with its error code, away from the field', async () => {
    const fixture = await opened();

    const field = await refusedItsFirstCode(fixture, {
      type: 'urn:vauban:problem:no-such-totp-enrolment',
      detail: 'No one-time code factor of yours awaits confirmation by that id.',
      status: 404,
    });

    expect(field.getAttribute('aria-invalid')).not.toBe('true');
    expect(field.getAttribute('aria-describedby')).toBeNull();
    expect(dialog()?.textContent).toContain(
      'No one-time code factor of yours awaits confirmation by that id.',
    );
    expect(dialog()?.textContent).toContain('urn:vauban:problem:no-such-totp-enrolment');
    expect(control('Copy error code')).toBeDefined();
  });

  it('adds a passkey as offered, named by the person', async () => {
    const fixture = await opened();
    passkeys.create.mockResolvedValue({ id: 'created-credential' });

    control('Add a passkey')!.click();
    await settled(fixture);
    type('Name of the passkey (required)', 'Security key');
    control('Create the passkey')!.click();
    await settled(fixture);
    answer(
      { method: 'POST', url: '/offered/passkeys' },
      {
        options: { publicKey: { challenge: 'offered' } },
        finish: { method: 'POST', href: '/offered/passkeys/registration' },
      },
      OK,
    );
    await settled(fixture);
    const credential = answer(
      { method: 'POST', url: '/offered/passkeys/registration' },
      { id: SECURITY_KEY.id },
      CREATED,
    );
    await settled(fixture);
    await reread(fixture, { ...FACTORS, passkeys: [UNNAMED_PASSKEY, SECURITY_KEY] });
    const naming = answer({ method: 'PUT', url: SECURITY_KEY.rename.href }, null, NO_CONTENT);
    await settled(fixture);
    await reread(fixture, {
      ...FACTORS,
      passkeys: [UNNAMED_PASSKEY, { ...SECURITY_KEY, name: 'Security key' }],
    });
    await sessionReread(fixture);

    expect(passkeys.create).toHaveBeenCalledWith({ publicKey: { challenge: 'offered' } });
    expect(credential).toEqual({ id: 'created-credential' });
    expect(naming).toEqual({ name: 'Security key' });
    expect(text(fixture)).toContain('Security key');
  });

  it('keeps the focus on a busy button while creating a passkey, and sends nothing more when pressed again', async () => {
    const fixture = await opened();
    control('Add a passkey')!.click();
    await settled(fixture);
    type('Name of the passkey (required)', 'Security key');
    const sending = control('Create the passkey')!;
    sending.focus();

    sending.click();
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne({ method: 'POST', url: '/offered/passkeys' });
    expectFocusedAndBusy(sending);
  });

  const NONE = { ...FACTORS, totp: [], passkeys: [], recoveryCodesLeft: 0 };

  /** Adds an authenticator app the server answers `confirmed` for, then holds `held`. */
  async function addAnAuthenticatorApp(
    fixture: ComponentFixture<SecondFactors>,
    confirmed: object,
    held: object,
  ) {
    await sentAFirstCode(fixture);
    answer({ method: 'POST', url: '/offered/totp/a2/confirmation' }, confirmed, CREATED);
    await settled(fixture);
    await reread(fixture, held);
    answer({ method: 'PUT', url: LAPTOP.rename.href }, null, NO_CONTENT);
    await settled(fixture);
    await reread(fixture, held);
    await sessionReread(fixture);
  }

  it('shows the recovery codes issued with a first authenticator app this once', async () => {
    const fixture = await opened(NONE);

    await addAnAuthenticatorApp(
      fixture,
      { recoveryCodes: NEW_RECOVERY_CODES },
      { ...NONE, totp: [LAPTOP], recoveryCodesLeft: 10 },
    );

    expect(codesShown(fixture)).toEqual(NEW_RECOVERY_CODES);
    expect(text(fixture)).toContain('Your recovery codes — shown once, here, now');
    expect(text(fixture)).toContain('10 of 10 left');
  });

  it('puts focus on what is said of the codes shown with a first authenticator app', async () => {
    const fixture = await opened(NONE);

    await addAnAuthenticatorApp(
      fixture,
      { recoveryCodes: NEW_RECOVERY_CODES },
      { ...NONE, totp: [LAPTOP], recoveryCodesLeft: 10 },
    );

    expect(codesStatement()).toBeDefined();
    expect(document.activeElement).toBe(codesStatement());
  });

  it('shows no recovery codes when a further factor is added', async () => {
    const fixture = await opened();

    await addAnAuthenticatorApp(
      fixture,
      { recoveryCodes: null },
      { ...FACTORS, totp: [PHONE, LAPTOP] },
    );

    expect(codesShown(fixture)).toEqual([]);
    expect(text(fixture)).toContain('8 of 10 left');
  });

  it('shows the recovery codes issued with a first passkey, even when naming it is refused', async () => {
    const fixture = await opened(NONE);
    passkeys.create.mockResolvedValue({ id: 'created-credential' });

    control('Add a passkey')!.click();
    await settled(fixture);
    type('Name of the passkey (required)', 'Security key');
    control('Create the passkey')!.click();
    await settled(fixture);
    answer(
      { method: 'POST', url: '/offered/passkeys' },
      {
        options: { publicKey: { challenge: 'offered' } },
        finish: { method: 'POST', href: '/offered/passkeys/registration' },
      },
      OK,
    );
    await settled(fixture);
    answer(
      { method: 'POST', url: '/offered/passkeys/registration' },
      { id: SECURITY_KEY.id, recoveryCodes: NEW_RECOVERY_CODES },
      CREATED,
    );
    await settled(fixture);
    await reread(fixture, { ...NONE, passkeys: [SECURITY_KEY], recoveryCodesLeft: 10 });
    answer(
      { method: 'PUT', url: SECURITY_KEY.rename.href },
      { type: 'about:blank', detail: 'That name is too long.', status: 409 },
      CONFLICT,
    );
    await settled(fixture);
    await sessionReread(fixture);

    expect(codesShown(fixture)).toEqual(NEW_RECOVERY_CODES);
    expect(document.activeElement).toBe(codesStatement());
  });

  it('renames a factor through the rename it offers', async () => {
    const fixture = await opened();

    control('Rename Phone')!.click();
    await settled(fixture);
    type('New name for Phone (required)', 'Work phone');
    control('Save')!.click();
    await settled(fixture);
    const naming = answer({ method: 'PUT', url: PHONE.rename.href }, null, NO_CONTENT);
    await settled(fixture);
    await reread(fixture, { ...FACTORS, totp: [{ ...PHONE, name: 'Work phone' }] });

    expect(naming).toEqual({ name: 'Work phone' });
    expect(text(fixture)).toContain('Work phone');
    expect(toasted()).toEqual(['success: Phone is now named Work phone.']);
    expect(document.activeElement).toBe(control('Rename Work phone'));
  });

  it('keeps the focus on a busy button while renaming a factor, and sends nothing more when pressed again', async () => {
    const fixture = await opened();
    control('Rename Phone')!.click();
    await settled(fixture);
    type('New name for Phone (required)', 'Work phone');
    const sending = control('Save')!;
    sending.focus();

    sending.click();
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne({ method: 'PUT', url: PHONE.rename.href });
    expectFocusedAndBusy(sending);
    expect(sending.textContent?.trim()).toBe('Saving…');
  });

  it('removes a factor through the remove it offers', async () => {
    const fixture = await opened();

    await confirmedRemoval(fixture);
    answer({ method: 'DELETE', url: PHONE.remove.href }, null, NO_CONTENT);
    await settled(fixture);
    await reread(fixture, { ...FACTORS, totp: [] });

    expect(text(fixture)).not.toContain('Phone');
    expect(toasted()).toEqual(['success: Phone is removed.']);
    expect(document.activeElement?.id).toBe('authenticator-apps');
  });

  it('says on a factor’s Remove… that its removal waits, until the proof asked for is given up', async () => {
    const fixture = await opened();

    await confirmedRemoval(fixture);
    await settled(fixture);
    pressWhileBusy(control('Remove Phone…'));
    answer(
      { method: 'DELETE', url: PHONE.remove.href },
      proofRequired({ proveWithTotp: PROVE_WITH_CODE }),
      FORBIDDEN,
    );
    await settled(fixture);
    pressWhileBusy(control('Remove Phone…'));
    control('Cancel')!.click();
    await settled(fixture);

    expect(control('Remove Phone…')!.hasAttribute('aria-busy')).toBe(false);
  });

  it('issues recovery codes once while it waits, and says so on its button', async () => {
    const fixture = await opened();

    control('Issue new recovery codes…')!.click();
    await settled(fixture);
    control('Issue new codes')!.click();
    await settled(fixture);
    pressWhileBusy(control('Issue new recovery codes…'));
    answer({ method: 'POST', url: ISSUE_RECOVERY_CODES.href }, { detail: 'Not now.' }, FORBIDDEN);
    await settled(fixture);

    expect(control('Issue new recovery codes…')!.hasAttribute('aria-busy')).toBe(false);
  });

  it('asks before removing a factor, and keeps it when that is cancelled', async () => {
    const fixture = await opened();

    control('Remove Phone…')!.click();
    await settled(fixture);
    const asked = dialog()?.textContent;
    control('Cancel')!.click();
    await settled(fixture);

    expect(asked).toContain('Remove Phone?');
    expect(asked).toContain('It no longer finishes your sign-in.');
    server.expectNone({ method: 'DELETE', url: PHONE.remove.href });
    expect(toasted()).toEqual([]);
  });

  it('warns that the last factor leaves the password alone to sign in', async () => {
    const fixture = await opened({ ...FACTORS, passkeys: [] });

    control('Remove Phone…')!.click();
    await settled(fixture);

    expect(dialog()?.textContent).toContain('your password alone then signs you in');
  });

  it('asks before issuing new recovery codes, saying the codes held stop working', async () => {
    const fixture = await opened();

    control('Issue new recovery codes…')!.click();
    await settled(fixture);

    expect(dialog()?.textContent).toContain('Replace your recovery codes?');
    expect(dialog()?.textContent).toContain('The codes you hold now stop working at once.');
  });

  it('keeps the recovery codes held when asking is cancelled', async () => {
    const fixture = await opened();

    control('Issue new recovery codes…')!.click();
    await settled(fixture);
    control('Cancel')!.click();
    await settled(fixture);

    expect(dialog()).toBeNull();
    expect(text(fixture)).toContain('8 of 10 left');
  });

  it('issues new recovery codes as offered and shows them this once', async () => {
    const fixture = await opened();

    control('Issue new recovery codes…')!.click();
    await settled(fixture);
    control('Issue new codes')!.click();
    answer(
      { method: 'POST', url: ISSUE_RECOVERY_CODES.href },
      { codes: NEW_RECOVERY_CODES },
      CREATED,
    );
    await settled(fixture);
    await reread(fixture, { ...FACTORS, recoveryCodesLeft: 10 });

    expect(codesShown(fixture)).toEqual(NEW_RECOVERY_CODES);
    expect(text(fixture)).toContain('Your previous ten no longer work.');
    expect(text(fixture)).toContain('10 of 10 left');
    expect(document.activeElement).toBe(codesStatement());
  });

  it('asks for a fresh proof when the server does, and completes the change with a code', async () => {
    const fixture = await opened();

    await confirmedRemoval(fixture);
    answer(
      { method: 'DELETE', url: PHONE.remove.href },
      proofRequired({ proveWithTotp: PROVE_WITH_CODE, proveWithPasskey: PROVE_WITH_PASSKEY }),
      FORBIDDEN,
    );
    await settled(fixture);
    expect(dialog()?.textContent).toContain('Prove it is you');
    expect(dialog()?.textContent).toContain('To remove Phone.');
    type('Code from your authenticator app (required)', '654321');
    control('Confirm')!.click();
    await settled(fixture);
    const proven = answer({ method: 'POST', url: PROVE_WITH_CODE.href }, null, NO_CONTENT);
    await settled(fixture);
    answer({ method: 'DELETE', url: PHONE.remove.href }, null, NO_CONTENT);
    await settled(fixture);
    await reread(fixture, { ...FACTORS, totp: [] });

    expect(proven).toEqual({ code: '654321' });
    expect(dialog()).toBeNull();
    expect(text(fixture)).not.toContain('Phone');
  });

  it('asks for a fresh proof when the server does, and completes the change with a passkey', async () => {
    const fixture = await opened();
    passkeys.get.mockResolvedValue({ id: 'asserted' });

    await confirmedRemoval(fixture);
    answer(
      { method: 'DELETE', url: PHONE.remove.href },
      proofRequired({ proveWithPasskey: PROVE_WITH_PASSKEY }),
      FORBIDDEN,
    );
    await settled(fixture);
    expect(control('Confirm')).toBeUndefined();
    control('Use a passkey')!.click();
    answer(
      { method: 'POST', url: PROVE_WITH_PASSKEY.href },
      {
        options: { publicKey: { challenge: 'proof' } },
        verify: { method: 'POST', href: '/offered/passkey-proof' },
      },
      OK,
    );
    await settled(fixture);
    const assertion = answer({ method: 'POST', url: '/offered/passkey-proof' }, null, NO_CONTENT);
    await settled(fixture);
    answer({ method: 'DELETE', url: PHONE.remove.href }, null, NO_CONTENT);
    await settled(fixture);
    await reread(fixture, { ...FACTORS, totp: [] });

    expect(passkeys.get).toHaveBeenCalledWith({ publicKey: { challenge: 'proof' } });
    expect(assertion).toEqual({ id: 'asserted' });
    expect(dialog()).toBeNull();
  });

  it('asks for the password when the server offers it, and completes the change with it', async () => {
    const fixture = await opened();

    await confirmedRemoval(fixture);
    answer(
      { method: 'DELETE', url: PHONE.remove.href },
      proofRequired({ proveWithPassword: PROVE_WITH_CODE }),
      FORBIDDEN,
    );
    await settled(fixture);
    type('Your password (required)', 'correct horse battery staple');
    control('Confirm')!.click();
    await settled(fixture);
    const proven = answer({ method: 'POST', url: PROVE_WITH_CODE.href }, null, NO_CONTENT);
    await settled(fixture);
    answer({ method: 'DELETE', url: PHONE.remove.href }, null, NO_CONTENT);
    await settled(fixture);
    await reread(fixture, { ...FACTORS, totp: [] });

    expect(proven).toEqual({ password: 'correct horse battery staple' });
    expect(dialog()).toBeNull();
  });

  it('keeps the focus on a busy button while a code is proven, and sends nothing more when pressed again', async () => {
    const fixture = await opened();
    await confirmedRemoval(fixture);
    answer(
      { method: 'DELETE', url: PHONE.remove.href },
      proofRequired({ proveWithTotp: PROVE_WITH_CODE }),
      FORBIDDEN,
    );
    await settled(fixture);
    type('Code from your authenticator app (required)', '654321');
    const sending = control('Confirm')!;
    sending.focus();

    sending.click();
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne({ method: 'POST', url: PROVE_WITH_CODE.href });
    expectFocusedAndBusy(sending);
    expect(sending.textContent?.trim()).toBe('Confirming…');
  });

  it('keeps the focus on a busy button while a password is proven, and sends nothing more when pressed again', async () => {
    const fixture = await opened();
    await confirmedRemoval(fixture);
    answer(
      { method: 'DELETE', url: PHONE.remove.href },
      proofRequired({ proveWithPassword: PROVE_WITH_CODE }),
      FORBIDDEN,
    );
    await settled(fixture);
    type('Your password (required)', 'correct horse battery staple');
    const sending = control('Confirm')!;
    sending.focus();

    sending.click();
    await settled(fixture);
    sending.click();
    await settled(fixture);

    server.expectOne({ method: 'POST', url: PROVE_WITH_CODE.href });
    expectFocusedAndBusy(sending);
    expect(sending.textContent?.trim()).toBe('Confirming…');
  });

  /** Asks to remove a factor, held until it is proven by a code or a passkey. */
  async function askedForProof(fixture: ComponentFixture<SecondFactors>) {
    await confirmedRemoval(fixture);
    answer(
      { method: 'DELETE', url: PHONE.remove.href },
      proofRequired({ proveWithTotp: PROVE_WITH_CODE, proveWithPasskey: PROVE_WITH_PASSKEY }),
      FORBIDDEN,
    );
    await settled(fixture);
  }

  it('says it waits for the passkey only where the passkey proves', async () => {
    const fixture = await opened();
    await askedForProof(fixture);

    control('Use a passkey')!.click();
    await settled(fixture);

    server.expectOne({ method: 'POST', url: PROVE_WITH_PASSKEY.href });
    expect(control('Waiting for your passkey…')).toBeDefined();
    expect(control('Confirm')).toBeDefined();
  });

  it('says it confirms only where the code proves', async () => {
    const fixture = await opened();
    await askedForProof(fixture);
    type('Code from your authenticator app (required)', '654321');

    control('Confirm')!.click();
    await settled(fixture);

    server.expectOne({ method: 'POST', url: PROVE_WITH_CODE.href });
    expect(control('Confirming…')).toBeDefined();
    expect(control('Use a passkey')).toBeDefined();
  });

  it('says over the page why the last factor could not be removed', async () => {
    const fixture = await opened({ ...FACTORS, passkeys: [] });

    await confirmedRemoval(fixture);
    answer(
      { method: 'DELETE', url: PHONE.remove.href },
      {
        type: 'urn:vauban:problem:last-second-factor',
        detail: 'The install requires a second factor. Enrol another before removing this one.',
        status: 409,
      },
      CONFLICT,
    );
    await settled(fixture);

    expect(toasted()).toEqual([
      'error: Could not remove Phone. The install requires a second factor. Enrol another before removing this one.',
    ]);
  });

  it('tells a provider principal why, and offers it nothing', async () => {
    const fixture = TestBed.createComponent(SecondFactors);
    fixture.detectChanges();
    answer(
      { method: 'GET', url: SECOND_FACTORS.href },
      {
        type: 'urn:vauban:problem:second-factors-at-provider',
        detail: 'Your second factors are managed by your identity provider, not by Vauban.',
        status: 403,
      },
      FORBIDDEN,
    );
    await settled(fixture);

    expect(text(fixture)).toContain(
      'Your second factors are managed by your identity provider, not by Vauban.',
    );
    expect((fixture.nativeElement as HTMLElement).querySelectorAll('button')).toHaveLength(0);
  });
});
