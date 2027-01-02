import { Clipboard } from '@angular/cdk/clipboard';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { PASSKEYS } from '@core/passkeys/passkeys';
import { dismissToasts, toasted } from '@core/toasts/toasts.testing';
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
  granted: [] as object[],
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

const ACCESS = '/api/principals/jordan/access';

const CAN_END = {
  ...JORDAN,
  accessEnded: false,
  affordances: {
    ...JORDAN.affordances,
    heldAccess: { method: 'GET', href: ACCESS },
    endAccess: { method: 'DELETE', href: ACCESS },
  },
};

const ENDED = {
  name: 'jordan',
  kind: 'person',
  accessEnded: true,
  affordances: {
    heldAccess: { method: 'GET', href: ACCESS },
    restoreAccess: { method: 'PUT', href: ACCESS },
  },
};

const HELD = {
  sessions: 3,
  tokens: 2,
  administeredRepositories: ['released/app', 'team-a/api'],
  signsInWithAPassword: true,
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
        provideRouter([]),
        { provide: Clipboard, useValue: clipboard },
        { provide: PASSKEYS, useValue: { get: vi.fn(), create: vi.fn() } },
      ],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(home);
    await loading;
  }

  beforeEach(() => dismissToasts());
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

  /** Opens the list `name`, as its tab does. */
  async function listed(fixture: ComponentFixture<Principals>, name: string) {
    Array.from(document.querySelectorAll<HTMLElement>('[role="tab"]'))
      .find((tab) => tab.textContent?.trim().startsWith(name))!
      .click();
    await settled(fixture);
  }

  /** Presses `pressed`, which asks first, then confirms with `action`. */
  async function confirmed(
    fixture: ComponentFixture<Principals>,
    { pressed, action }: { pressed: string; action: string },
  ) {
    control(pressed)!.click();
    await settled(fixture);
    control(action)!.click();
    await settled(fixture);
  }

  const WITHDRAW_SAM = {
    pressed: 'Withdraw the invitation for sam…',
    action: 'Withdraw invitation',
  };
  const WITHDRAW_RESET = {
    pressed: 'Withdraw the reset link for jordan…',
    action: 'Withdraw reset link',
  };
  const DECLINE_ROBIN = { pressed: 'Decline robin…', action: 'Decline request' };

  function type(label: string, value: string) {
    const labelled = Array.from(document.querySelectorAll('label')).find(
      (candidate) => candidate.textContent?.trim() === label,
    );
    const field = document.getElementById(labelled!.htmlFor) as HTMLInputElement;
    field.value = value;
    field.dispatchEvent(new Event('input'));
  }

  /** The list on screen, by the name of its tab. */
  function onScreen() {
    return document.querySelector('[role="tab"][aria-selected="true"]')?.textContent?.trim();
  }

  it('opens on everyone, and counts what waits in the other lists', async () => {
    await served();
    await opened();

    const lists = Array.from(document.querySelectorAll('[role="tab"]'), ({ textContent }) =>
      textContent?.trim(),
    );
    expect(onScreen()).toBe('Everyone');
    expect(lists).toEqual(['Everyone', 'Invitations (1)', 'Sign-up (1)', 'Password resets (0)']);
  });

  it('keeps the list chosen on screen once it is read again', async () => {
    await served();
    const fixture = await opened();
    await listed(fixture, 'Invitations');

    await confirmed(fixture, WITHDRAW_SAM);
    answer({ method: 'DELETE', url: SAM.withdraw.href }, null, NO_CONTENT);
    await settled(fixture);
    answer(INVITATIONS, { invitations: [], invite: INVITE });
    await settled(fixture);

    expect(onScreen()).toBe('Invitations (0)');
  });

  it('asks for the name of the person to invite only once inviting is pressed', async () => {
    await served();
    const fixture = await opened();
    const before = document.getElementById('invitee');

    control('Invite a person')!.click();
    await settled(fixture);

    expect(before).toBeNull();
    expect(document.querySelector('[role="dialog"]')?.textContent).toContain(
      'Name of the person to invite',
    );
  });

  it('closes the invitation form once the link is issued', async () => {
    await served();
    const fixture = await opened();

    await invited(fixture);

    expect(document.getElementById('invitee')).toBeNull();
  });

  it('invites a person and shows the link that opens the invitation, once, to copy', async () => {
    await served();
    const fixture = await opened();

    control('Invite a person')!.click();
    await settled(fixture);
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

    await confirmed(fixture, WITHDRAW_RESET);
    answer(WAITING_RESET.withdraw, null, NO_CONTENT);
    await settled(fixture);
    answer(RESETS, { resetLinks: [], issue: ISSUE_RESET });
    await settled(fixture);

    expect(text(fixture)).toContain('No reset link is waiting.');
  });

  /** Invites alex and answers until the link is on screen. */
  async function invited(fixture: ComponentFixture<Principals>) {
    control('Invite a person')!.click();
    await settled(fixture);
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

    await confirmed(fixture, WITHDRAW_SAM);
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
    expect(toasted()).toEqual(['success: Sign-up is now open.']);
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

  it('says what approving gives a name the declaration grants, beside its Approve', async () => {
    await served();
    const granted = [
      { repository: 'released', actions: ['read'] },
      { repository: 'team/app', actions: ['read', 'write'] },
    ];
    await opened({ signUp: { isOpen: true, requests: [{ ...ROBIN, granted }], switch: SWITCH } });

    const notice = document.getElementById(
      control('Approve robin')!.getAttribute('aria-describedby')!,
    );

    expect(notice?.textContent?.trim()).toBe(
      'Approving gives robin read and write on team/app and read on released.',
    );
  });

  it('leaves several read-only repositories to open in place', async () => {
    await served();
    const granted = [
      { repository: 'mirror', actions: ['read'] },
      { repository: 'released', actions: ['read'] },
      { repository: 'team/app', actions: ['read', 'write'] },
    ];
    const fixture = await opened({
      signUp: { isOpen: true, requests: [{ ...ROBIN, granted }], switch: SWITCH },
    });

    const more = (fixture.nativeElement as HTMLElement).querySelector('details');

    expect(text(fixture)).toContain('Approving gives robin read and write on team/app.');
    expect(more?.querySelector('summary')?.textContent?.trim()).toBe(
      '2 more repositories, read only',
    );
    expect(more?.textContent).toContain('mirror');
    expect(more?.textContent).toContain('released');
  });

  it('says nothing of grants for a name the declaration names nowhere', async () => {
    await served();
    const fixture = await opened({
      signUp: { isOpen: true, requests: [ROBIN], switch: SWITCH },
    });

    expect(text(fixture)).not.toContain('Approving gives');
    expect(control('Approve robin')!.hasAttribute('aria-describedby')).toBe(false);
  });

  it('says that a name is approved with what it is granted, with focus on the next request', async () => {
    await served();
    const granted = [{ repository: 'team/app', actions: ['read'] }];
    const sam = {
      ...ROBIN,
      name: 'sam',
      approve: { method: 'POST', href: '/api/sign-up-requests/sam/approval' },
    };
    const fixture = await opened({
      signUp: { isOpen: true, requests: [{ ...ROBIN, granted }, sam], switch: SWITCH },
    });
    await listed(fixture, 'Sign-up');
    control('Approve robin')!.click();
    answer({ method: 'POST', url: ROBIN.approve.href }, null, NO_CONTENT);
    await settled(fixture);
    answer(SIGN_UP_REQUESTS, { isOpen: true, requests: [sam], switch: SWITCH });
    await settled(fixture);

    expect(toasted()).toEqual([
      'success: robin is approved, with what the repositories’ declaration grants them.',
    ]);
    expect(document.activeElement).toBe(control('Approve sam'));
  });

  it('says a name is approved with focus on the section heading when no request is left', async () => {
    await served();
    const fixture = await opened({ signUp: { isOpen: true, requests: [ROBIN], switch: SWITCH } });
    await listed(fixture, 'Sign-up');

    control('Approve robin')!.click();
    answer({ method: 'POST', url: ROBIN.approve.href }, null, NO_CONTENT);
    await settled(fixture);
    answer(SIGN_UP_REQUESTS, { isOpen: true, requests: [], switch: SWITCH });
    await settled(fixture);

    expect(toasted()).toEqual(['success: robin is approved.']);
    expect(document.activeElement?.id).toBe('sign-up');
  });

  it('declines a sign-up request as offered', async () => {
    await served();
    const fixture = await opened();

    await confirmed(fixture, DECLINE_ROBIN);
    answer({ method: 'DELETE', url: ROBIN.decline.href }, null, NO_CONTENT);
    await settled(fixture);
    answer(SIGN_UP_REQUESTS, { isOpen: false, requests: [], switch: SWITCH });
    await settled(fixture);

    expect(text(fixture)).toContain('No request is waiting.');
  });

  const LEE_INVITED = {
    ...SAM,
    name: 'lee',
    withdraw: { method: 'DELETE', href: '/api/invitations/lee' },
  };
  const LEE_RESET = {
    ...WAITING_RESET,
    name: 'lee',
    withdraw: { method: 'DELETE', href: '/api/password-resets/lee' },
  };
  const LEE_REQUESTING = {
    ...ROBIN,
    name: 'lee',
    decline: { method: 'DELETE', href: '/api/sign-up-requests/lee' },
  };
  const invitations = (...waiting: object[]) => ({ invitations: waiting, invite: INVITE });
  const resets = (...waiting: object[]) => ({ resetLinks: waiting, issue: ISSUE_RESET });
  const signUp = (...waiting: object[]) => ({ isOpen: true, requests: waiting, switch: SWITCH });

  it.each([
    {
      gone: 'an invitation is withdrawn',
      section: 'Invitations',
      reads: { invitations: invitations(SAM, LEE_INVITED) },
      asked: WITHDRAW_SAM,
      change: SAM.withdraw,
      read: INVITATIONS,
      left: invitations(LEE_INVITED),
      next: 'Withdraw the invitation for lee…',
      said: 'sam’s invitation is withdrawn.',
    },
    {
      gone: 'a reset link is withdrawn',
      section: 'Password resets',
      reads: { resets: resets(WAITING_RESET, LEE_RESET) },
      asked: WITHDRAW_RESET,
      change: WAITING_RESET.withdraw,
      read: RESETS,
      left: resets(LEE_RESET),
      next: 'Withdraw the reset link for lee…',
      said: 'jordan’s reset link is withdrawn.',
    },
    {
      gone: 'a request is declined',
      section: 'Sign-up',
      reads: { signUp: signUp(ROBIN, LEE_REQUESTING) },
      asked: DECLINE_ROBIN,
      change: ROBIN.decline,
      read: SIGN_UP_REQUESTS,
      left: signUp(LEE_REQUESTING),
      next: 'Decline lee…',
      said: 'robin’s request is declined.',
    },
  ])(
    'says that $gone, with focus on the next one',
    async ({ section, reads, asked, change, read, left, next, said }) => {
      await served();
      const fixture = await opened(reads);
      await listed(fixture, section);

      await confirmed(fixture, asked);
      answer(change, null, NO_CONTENT);
      await settled(fixture);
      answer(read, left);
      await settled(fixture);

      expect(toasted()).toEqual([`success: ${said}`]);
      expect(document.activeElement).toBe(control(next));
    },
  );

  it.each([
    {
      section: 'Invitations',
      reads: { invitations: invitations(SAM) },
      asked: WITHDRAW_SAM,
      change: SAM.withdraw,
      read: INVITATIONS,
      left: invitations(),
      heading: 'invitations',
    },
    {
      section: 'Password resets',
      reads: { resets: resets(WAITING_RESET) },
      asked: WITHDRAW_RESET,
      change: WAITING_RESET.withdraw,
      read: RESETS,
      left: resets(),
      heading: 'password-resets',
    },
    {
      section: 'Sign-up',
      reads: { signUp: signUp(ROBIN) },
      asked: DECLINE_ROBIN,
      change: ROBIN.decline,
      read: SIGN_UP_REQUESTS,
      left: signUp(),
      heading: 'sign-up',
    },
  ])(
    'moves focus to the $section heading once its last row is gone',
    async ({ section, reads, asked, change, read, left, heading }) => {
      await served();
      const fixture = await opened(reads);
      await listed(fixture, section);

      await confirmed(fixture, asked);
      answer(change, null, NO_CONTENT);
      await settled(fixture);
      answer(read, left);
      await settled(fixture);

      expect(document.activeElement?.id).toBe(heading);
    },
  );

  it.each([
    {
      change: 'an invitation',
      reads: { invitations: invitations(SAM) },
      pressed: WITHDRAW_SAM.pressed,
      offered: SAM.withdraw,
      question: 'Withdraw sam’s invitation?',
      consequence: 'Its link stops working now. To let them join later, invite them again.',
    },
    {
      change: 'a reset link',
      reads: { resets: resets(WAITING_RESET) },
      pressed: WITHDRAW_RESET.pressed,
      offered: WAITING_RESET.withdraw,
      question: 'Withdraw jordan’s reset link?',
      consequence:
        'It stops working now. If they still need a new password, issue them another link.',
    },
    {
      change: 'a request',
      reads: { signUp: signUp(ROBIN) },
      pressed: DECLINE_ROBIN.pressed,
      offered: ROBIN.decline,
      question: 'Decline robin’s request?',
      consequence:
        'Their request is deleted, with the password they chose. They can ask again while sign-up is open.',
    },
  ])(
    'asks before taking $change away, saying what it ends, and changes nothing when cancelled',
    async ({ reads, pressed, offered, question, consequence }) => {
      await served();
      const fixture = await opened(reads);

      control(pressed)!.click();
      await settled(fixture);
      const asked = document.querySelector('[role=dialog]')!.textContent!.replace(/\s+/g, ' ');
      control('Cancel')!.click();
      await settled(fixture);

      expect(asked).toContain(question);
      expect(asked).toContain(consequence);
      expect(document.querySelector('[role=dialog]')).toBeNull();
      server.expectNone({ method: offered.method, url: offered.href });
    },
  );

  it('says nothing of a withdrawal given up when asked to prove it is you', async () => {
    await served();
    const fixture = await opened();

    await confirmed(fixture, WITHDRAW_SAM);
    answer(SAM.withdraw, PROOF_REQUIRED, FORBIDDEN);
    await settled(fixture);
    control('Cancel')!.click();
    await settled(fixture);

    expect(toasted()).toEqual([]);
    expect(control(WITHDRAW_SAM.pressed)).toBeDefined();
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
    expect(toasted()).toEqual(['success: A second factor is now required of everyone.']);
  });

  const RESET_FACTORS = { method: 'DELETE', url: JORDAN.affordances.resetFactors.href };

  /** Asks to reset jordan's second factors, and confirms it. */
  async function factorsReset(fixture: ComponentFixture<Principals>) {
    control('Reset second factors of jordan…')!.click();
    await settled(fixture);
    control('Reset second factors')!.click();
    await settled(fixture);
  }

  it('asks before resetting a person’s second factors, saying what stops', async () => {
    await served();
    const fixture = await opened();

    control('Reset second factors of jordan…')!.click();
    await settled(fixture);

    const asked = document.querySelector('[role=dialog]')!.textContent!.replace(/\s+/g, ' ');
    expect(asked).toContain('Reset jordan’s second factors?');
    expect(asked).toContain(
      'Their passkeys, authenticator apps and recovery codes stop working, and their sessions end now. Make sure it is really them who asked.',
    );
  });

  it('resets nothing when the question is cancelled', async () => {
    await served();
    const fixture = await opened();
    control('Reset second factors of jordan…')!.click();
    await settled(fixture);

    control('Cancel')!.click();
    await settled(fixture);

    expect(document.querySelector('[role=dialog]')).toBeNull();
    server.expectNone(RESET_FACTORS);
  });

  it('says that a person’s second factors are reset', async () => {
    await served();
    const fixture = await opened();

    await factorsReset(fixture);
    answer(RESET_FACTORS, null, NO_CONTENT);
    await settled(fixture);

    expect(toasted()).toEqual(['success: The second factors of jordan are reset.']);
  });

  it('says why a person’s second factors could not be reset', async () => {
    await served();
    const fixture = await opened();

    await factorsReset(fixture);
    answer(RESET_FACTORS, null, { status: 503, statusText: 'Service Unavailable' });
    await settled(fixture);

    expect(toasted()).toEqual([
      'error: Could not reset jordan’s second factors. This is unavailable for now. Try again in a moment.',
    ]);
  });

  it('moves focus to copying an invitation link once it is issued', async () => {
    await served();
    const fixture = await opened();

    await invited(fixture);

    expect(document.activeElement).toBe(control('Copy the invitation link for alex'));
  });

  it('offers no reset of second factors for a service account', async () => {
    await served();
    await opened();

    expect(control('Reset second factors of ci…')).toBeUndefined();
  });

  it('moves focus to copying a reset link once it is issued', async () => {
    await served();
    const fixture = await opened();

    await resetIssued(fixture);

    expect(document.activeElement).toBe(control('Copy the reset link for jordan'));
  });

  it('says why no reset link could be issued', async () => {
    await served();
    const fixture = await opened();

    control('Issue a password reset link for jordan')!.click();
    await settled(fixture);
    answer(ISSUE_RESET, null, { status: 503, statusText: 'Service Unavailable' });
    await settled(fixture);

    expect(toasted()).toEqual([
      'error: Could not issue a password reset link for jordan. This is unavailable for now. Try again in a moment.',
    ]);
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

    control('Invite a person')!.click();
    await settled(fixture);
    type('Name of the person to invite', 'alex');
    control('Invite')!.click();
    await settled(fixture);
    answer({ method: 'POST', url: INVITE.href }, PROOF_REQUIRED, FORBIDDEN);
    await settled(fixture);
    expect(Array.from(document.querySelectorAll('[role="dialog"]')).at(-1)?.textContent).toContain(
      'To invite alex.',
    );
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

  it('says why a request could not be approved', async () => {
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

    expect(toasted()).toEqual([
      'error: Could not approve robin. Only an install administrator may do this.',
    ]);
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

  /** Asks to change jordan's access, and answers what it holds. */
  async function considered(fixture: ComponentFixture<Principals>, name: string, held = HELD) {
    control(name)!.click();
    answer({ method: 'GET', url: ACCESS }, held);
    await settled(fixture);
  }

  /** Confirms the end of jordan's access, and answers it and the reads that follow. */
  async function ended(fixture: ComponentFixture<Principals>) {
    await considered(fixture, 'End access for jordan…');
    control('End access')!.click();
    await settled(fixture);
    answer({ method: 'DELETE', url: ACCESS }, null, NO_CONTENT);
    await settled(fixture);
    answer(PRINCIPALS, { principals: [CI, ENDED] });
    answer(RESETS, { resetLinks: [], issue: ISSUE_RESET });
    await settled(fixture);
  }

  it('reads what a person’s access holds once, however often its button is pressed, and says it waits', async () => {
    await served();
    const fixture = await opened({ principals: { principals: [CI, CAN_END] } });
    const ending = 'End access for jordan…';

    for (let press = 0; press < 25; press += 1) {
      control(ending)!.click();
    }
    await settled(fixture);

    expect(control(ending)!.getAttribute('aria-busy')).toBe('true');
    answer({ method: 'GET', url: ACCESS }, HELD);
    await settled(fixture);
    expect(control(ending)!.hasAttribute('aria-busy')).toBe(false);
  });

  it('says an access is ending on its button until the list is read again', async () => {
    await served();
    const fixture = await opened({ principals: { principals: [CI, CAN_END] } });
    await considered(fixture, 'End access for jordan…');

    control('End access')!.click();
    await settled(fixture);
    answer({ method: 'DELETE', url: ACCESS }, null, NO_CONTENT);
    await settled(fixture);

    expect(control('End access for jordan…')!.getAttribute('aria-busy')).toBe('true');
    answer(PRINCIPALS, { principals: [CI, ENDED] });
    answer(RESETS, { resetLinks: [], issue: ISSUE_RESET });
    await settled(fixture);
    expect(control('Restore access for jordan…')!.hasAttribute('aria-busy')).toBe(false);
  });

  it.each([
    { pressed: 'Approve robin', request: { method: 'POST', url: ROBIN.approve.href } },
    { pressed: 'Require of everyone', request: { method: 'PUT', url: CHANGE_POLICY.href } },
    { pressed: 'Open sign-up', request: { method: 'PUT', url: SWITCH.href } },
    {
      pressed: 'Issue a password reset link for jordan',
      request: { method: 'POST', url: ISSUE_RESET.href },
    },
    { pressed: 'More principals', request: { method: 'GET', url: '/api/principals?after=jordan' } },
  ])(
    'sends “$pressed” once while it waits, and may send it again',
    async ({ pressed, request }) => {
      await served();
      const next = { method: 'GET', href: '/api/principals?after=jordan' };
      const fixture = await opened({ principals: { principals: [CI, JORDAN], next } });

      control(pressed)!.click();
      control(pressed)!.click();
      await settled(fixture);

      expect(control(pressed)!.getAttribute('aria-busy')).toBe('true');
      answer(request, { detail: 'Not now.' }, FORBIDDEN);
      await settled(fixture);
      expect(control(pressed)!.hasAttribute('aria-busy')).toBe(false);
    },
  );

  it.each([
    { ...WITHDRAW_SAM, request: { method: 'DELETE', url: SAM.withdraw.href } },
    { ...WITHDRAW_RESET, request: { method: 'DELETE', url: WAITING_RESET.withdraw.href } },
    { ...DECLINE_ROBIN, request: { method: 'DELETE', url: ROBIN.decline.href } },
    {
      pressed: 'Reset second factors of jordan…',
      action: 'Reset second factors',
      request: { method: 'DELETE', url: JORDAN.affordances.resetFactors.href },
    },
  ])('says on “$pressed” that it waits once confirmed', async ({ pressed, action, request }) => {
    await served();
    const fixture = await opened({ resets: { resetLinks: [WAITING_RESET], issue: ISSUE_RESET } });

    await confirmed(fixture, { pressed, action });

    expect(control(pressed)!.getAttribute('aria-busy')).toBe('true');
    answer(request, { detail: 'Not now.' }, FORBIDDEN);
    await settled(fixture);
    expect(control(pressed)!.hasAttribute('aria-busy')).toBe(false);
  });

  it('sends an invitation once, however often it is submitted', async () => {
    await served();
    const fixture = await opened();
    control('Invite a person')!.click();
    await settled(fixture);
    type('Name of the person to invite', 'alex');

    control('Invite')!.click();
    control('Invite')!.click();
    await settled(fixture);

    expect(control('Invite')!.getAttribute('aria-busy')).toBe('true');
    answer(INVITE, { detail: 'Not now.' }, FORBIDDEN);
    await settled(fixture);
    expect(control('Invite')!.hasAttribute('aria-busy')).toBe(false);
  });

  it('asks before ending a person’s access, saying what stops and what they administer', async () => {
    await served();
    const fixture = await opened({ principals: { principals: [CI, CAN_END] } });

    await considered(fixture, 'End access for jordan…');

    const asked = document.querySelector('[role=dialog]')!.textContent!.replace(/\s+/g, ' ');
    expect(asked).toContain('End jordan’s access?');
    expect(asked).toContain(
      'Their 3 sessions end now. Their 2 tokens are refused from their next request. They administer released/app and team-a/api; anyone else who administers those still does. Service accounts’ tokens are not theirs and keep working: revoke any they could have copied.',
    );
  });

  it('ends nothing when the question is cancelled', async () => {
    await served();
    const fixture = await opened({ principals: { principals: [CI, CAN_END] } });
    await considered(fixture, 'End access for jordan…');

    control('Cancel')!.click();
    await settled(fixture);

    expect(document.querySelector('[role=dialog]')).toBeNull();
    server.expectNone({ method: 'DELETE', url: ACCESS });
  });

  it('says in words that a person’s access has ended, and moves focus to restoring it', async () => {
    await served();
    const fixture = await opened({ principals: { principals: [CI, CAN_END] } });

    await ended(fixture);

    expect(text(fixture)).toContain('jordanperson · Access ended');
    expect(toasted()).toEqual(['success: jordan’s access has ended.']);
    expect(document.activeElement).toBe(control('Restore access for jordan…'));
  });

  it('keeps another person’s reset link on screen when an access ends', async () => {
    await served();
    const sam = { ...CAN_END, name: 'sam', affordances: JORDAN.affordances };
    const fixture = await opened({ principals: { principals: [CAN_END, sam] } });
    control('Issue a password reset link for sam')!.click();
    await settled(fixture);
    answer(ISSUE_RESET, { ...ISSUED_RESET, name: 'sam' }, CREATED);
    await settled(fixture);
    answer(RESETS, { resetLinks: [], issue: ISSUE_RESET });
    await settled(fixture);

    await ended(fixture);

    expect(text(fixture)).toContain('The reset link for sam — shown once, here, now');
  });

  it('offers neither to end nor to restore access where the server offers none', async () => {
    await served();
    await opened();

    expect(control('End access for jordan…')).toBeUndefined();
    expect(control('Restore access for jordan…')).toBeUndefined();
  });

  it('shows a restored person’s link once, says their tokens stay revoked, and focuses its copy', async () => {
    await served();
    const fixture = await opened({ principals: { principals: [ENDED] } });
    await considered(fixture, 'Restore access for jordan…');
    expect(document.querySelector('[role=dialog]')!.textContent).toContain(
      'They sign in again with a new password, from a link shown once. Their API tokens stay revoked.',
    );

    control('Restore access')!.click();
    await settled(fixture);
    answer({ method: 'PUT', url: ACCESS }, { resetLink: ISSUED_RESET });
    await settled(fixture);
    answer(PRINCIPALS, { principals: [CAN_END] });
    answer(RESETS, { resetLinks: [WAITING_RESET], issue: ISSUE_RESET });
    await settled(fixture);

    expect(text(fixture)).toContain('The reset link for jordan — shown once, here, now');
    expect(text(fixture)).toContain('The API tokens they had stay revoked.');
    expect(text(fixture)).not.toContain('Their API tokens keep working.');
    expect(document.activeElement).toBe(control('Copy the reset link for jordan'));
  });

  it('restores a person who signs in through the provider without a link', async () => {
    await served();
    const fixture = await opened({ principals: { principals: [ENDED] } });
    await considered(fixture, 'Restore access for jordan…', {
      ...HELD,
      signsInWithAPassword: false,
    });
    expect(document.querySelector('[role=dialog]')!.textContent).toContain(
      'They sign in again through your identity provider. Their API tokens stay revoked.',
    );

    control('Restore access')!.click();
    await settled(fixture);
    answer({ method: 'PUT', url: ACCESS }, {});
    await settled(fixture);
    answer(PRINCIPALS, { principals: [CAN_END] });
    answer(RESETS, { resetLinks: [], issue: ISSUE_RESET });
    await settled(fixture);

    expect(toasted()).toEqual(['success: jordan’s access is restored.']);
    expect(document.activeElement).toBe(control('End access for jordan…'));
  });

  it('says why a person’s access could not be ended', async () => {
    await served();
    const fixture = await opened({ principals: { principals: [CAN_END] } });
    await considered(fixture, 'End access for jordan…');

    control('End access')!.click();
    await settled(fixture);
    answer(
      { method: 'DELETE', url: ACCESS },
      { type: 'about:blank', detail: 'This person’s access has already ended.', status: 409 },
      { status: 409, statusText: 'Conflict' },
    );
    await settled(fixture);

    expect(toasted()).toEqual([
      'error: Could not end jordan’s access. This person’s access has already ended.',
    ]);
  });

  it('asks to prove it is you before ending an access, naming the change', async () => {
    await served();
    const fixture = await opened({ principals: { principals: [CAN_END] } });
    await considered(fixture, 'End access for jordan…');

    control('End access')!.click();
    await settled(fixture);
    answer({ method: 'DELETE', url: ACCESS }, PROOF_REQUIRED, FORBIDDEN);
    await settled(fixture);

    expect(document.body.textContent).toContain('To end jordan’s access.');
  });

  it('lists the people whose access ended alone, and keeps that in the address', async () => {
    await served();
    const fixture = await opened({ principals: { principals: [CI, ENDED] } });
    const show = document.getElementById('access') as HTMLSelectElement;

    show.value = 'ended';
    show.dispatchEvent(new Event('change'));
    answer({ method: 'GET', url: `${PRINCIPALS.href}?accessEnded=true` }, { principals: [ENDED] });
    await settled(fixture);

    expect(control('Restore access for jordan…')).toBeDefined();
    expect(text(fixture)).not.toContain('ci service account');
    expect(TestBed.inject(Router).url).toBe('/?access=ended');
  });

  it('never says nobody’s access has ended of a list that shows everyone', async () => {
    await served();
    const fixture = await opened({ principals: { principals: [] } });

    expect(text(fixture)).not.toContain('Nobody’s access has ended.');
  });

  it('says nobody’s access has ended when none has', async () => {
    await served();
    const fixture = await opened();
    const show = document.getElementById('access') as HTMLSelectElement;

    show.value = 'ended';
    show.dispatchEvent(new Event('change'));
    answer({ method: 'GET', url: `${PRINCIPALS.href}?accessEnded=true` }, { principals: [] });
    await settled(fixture);

    expect(text(fixture)).toContain('Nobody’s access has ended.');
  });

  it('keeps every page of principals on screen once an access has ended', async () => {
    await served();
    const next = { method: 'GET', href: '/api/principals?after=ci' };
    const fixture = await opened({ principals: { principals: [CI], next } });
    control('More principals')!.click();
    answer(next, { principals: [CAN_END] });
    await settled(fixture);
    await considered(fixture, 'End access for jordan…');

    control('End access')!.click();
    await settled(fixture);
    answer({ method: 'DELETE', url: ACCESS }, null, NO_CONTENT);
    await settled(fixture);
    answer(PRINCIPALS, { principals: [CI], next });
    answer(RESETS, { resetLinks: [], issue: ISSUE_RESET });
    await settled(fixture);
    answer(next, { principals: [ENDED] });
    await settled(fixture);

    expect(control('Restore access for jordan…')).toBeDefined();
  });
});
