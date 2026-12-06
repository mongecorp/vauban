import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { components } from '@contract';
import { Session } from './session';

type SessionView = components['schemas']['SessionView'];
type SignedOutView = components['schemas']['SignedOutView'];
type SecondFactorDueView = components['schemas']['SecondFactorDueView'];

const UNAUTHORIZED = { status: 401, statusText: 'Unauthorized' };

const SIGNED_IN: SessionView = {
  principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' },
  affordances: {
    secondFactors: { method: 'GET', href: '/api/second-factors' },
    tokens: { method: 'GET', href: '/api/tokens' },
    signOut: { method: 'DELETE', href: '/api/session/offered-sign-out' },
  },
};

const SIGNED_OUT: SignedOutView = {
  type: 'urn:vauban:problem:session-required',
  detail: 'Sign in to continue.',
  status: 401,
  affordances: { signIn: { method: 'POST', href: '/api/session/offered-sign-in' } },
};

const SECOND_FACTOR_DUE: SecondFactorDueView = {
  type: 'urn:vauban:problem:second-factor-required',
  detail: 'Enter a code from your authenticator.',
  status: 401,
  affordances: {
    signOut: { method: 'DELETE', href: '/api/session' },
    useRecoveryCode: { method: 'POST', href: '/api/session/recovery-code' },
    verifyTotp: { method: 'POST', href: '/api/session/totp' },
  },
};

describe('Session', () => {
  let server: HttpTestingController;
  let session: Session;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    server = TestBed.inject(HttpTestingController);
    session = TestBed.inject(Session);
  });

  afterEach(() => server.verify());

  async function loadedWith(body: object, options?: { status: number; statusText: string }) {
    const loading = session.load();
    server.expectOne({ method: 'GET', url: '/api/session' }).flush(body, options);
    await loading;
  }

  it('is unknown until the server has answered', () => {
    expect(session.state().status).toBe('unknown');
  });

  it('is authenticated as the principal the server names', async () => {
    await loadedWith(SIGNED_IN);

    expect(session.state()).toEqual({ status: 'authenticated', view: SIGNED_IN });
  });

  it('is anonymous, with what the server offers instead, without a session', async () => {
    await loadedWith(SIGNED_OUT, UNAUTHORIZED);

    expect(session.state()).toEqual({ status: 'anonymous', view: SIGNED_OUT });
  });

  it('is pending, not authenticated, while a second factor is due', async () => {
    await loadedWith(SECOND_FACTOR_DUE, UNAUTHORIZED);

    expect(session.state()).toEqual({ status: 'pending', view: SECOND_FACTOR_DUE });
    expect(session.isAuthenticated()).toBe(false);
  });

  it('is anonymous with nothing offered when the server cannot say', async () => {
    await loadedWith({}, { status: 503, statusText: 'Service Unavailable' });

    expect(session.state()).toEqual({ status: 'anonymous' });
  });

  it('signs in through the sign-in the server offered', async () => {
    await loadedWith(SIGNED_OUT, UNAUTHORIZED);

    const signingIn = session.signIn({ name: 'alex', password: 'a long enough passphrase' });
    const request = server.expectOne('/api/session/offered-sign-in');
    request.flush(SIGNED_IN, { status: 201, statusText: 'Created' });
    await signingIn;

    expect(request.request.method).toBe('POST');
    expect(request.request.body).toEqual({ name: 'alex', password: 'a long enough passphrase' });
    expect(session.state()).toEqual({ status: 'authenticated', view: SIGNED_IN });
  });

  it('is pending after a sign-in that left a second factor due', async () => {
    await loadedWith(SIGNED_OUT, UNAUTHORIZED);

    const signingIn = session.signIn({ name: 'alex', password: 'a long enough passphrase' });
    server
      .expectOne('/api/session/offered-sign-in')
      .flush(SECOND_FACTOR_DUE, { status: 202, statusText: 'Accepted' });
    await signingIn;

    expect(session.state()).toEqual({ status: 'pending', view: SECOND_FACTOR_DUE });
  });

  it('stays anonymous and answers the problem when a sign-in is refused', async () => {
    await loadedWith(SIGNED_OUT, UNAUTHORIZED);
    const problem = {
      type: 'urn:vauban:problem:sign-in-refused',
      detail: 'The name or the password is not right.',
      status: 401,
    };

    const signingIn = session.signIn({ name: 'alex', password: 'wrong' });
    server.expectOne('/api/session/offered-sign-in').flush(problem, UNAUTHORIZED);

    expect(await signingIn).toEqual(problem);
    expect(session.state()).toEqual({ status: 'anonymous', view: SIGNED_OUT });
  });

  it('signs out through the sign-out the server offered, then holds what it offers instead', async () => {
    await loadedWith(SIGNED_IN);

    const signingOut = session.signOut();
    const request = server.expectOne('/api/session/offered-sign-out');
    request.flush(null, { status: 204, statusText: 'No Content' });
    server.expectOne({ method: 'GET', url: '/api/session' }).flush(SIGNED_OUT, UNAUTHORIZED);
    await signingOut;

    expect(request.request.method).toBe('DELETE');
    expect(session.state()).toEqual({ status: 'anonymous', view: SIGNED_OUT });
  });

  it('ends a session the server no longer knows', async () => {
    await loadedWith(SIGNED_IN);

    const ending = session.end();
    server.expectOne({ method: 'GET', url: '/api/session' }).flush(SIGNED_OUT, UNAUTHORIZED);
    await ending;

    expect(session.state()).toEqual({ status: 'anonymous', view: SIGNED_OUT });
  });

  it('is no longer authenticated from the moment it ends', async () => {
    await loadedWith(SIGNED_IN);

    void session.end();

    expect(session.isAuthenticated()).toBe(false);
    server.expectOne({ method: 'GET', url: '/api/session' }).flush(SIGNED_OUT, UNAUTHORIZED);
  });

  it('is authenticated once the server answers that the second step completed', async () => {
    await loadedWith(SECOND_FACTOR_DUE, UNAUTHORIZED);

    session.completed(SIGNED_IN);

    expect(session.state()).toEqual({ status: 'authenticated', view: SIGNED_IN });
  });

  it('completes no session that is not pending', async () => {
    await loadedWith(SIGNED_OUT, UNAUTHORIZED);

    session.completed(SIGNED_IN);

    expect(session.state()).toEqual({ status: 'anonymous', view: SIGNED_OUT });
  });

  it('keeps nothing in web storage', async () => {
    const local = vi.spyOn(Storage.prototype, 'setItem');

    await loadedWith(SIGNED_OUT, UNAUTHORIZED);
    const signingIn = session.signIn({ name: 'alex', password: 'a long enough passphrase' });
    server
      .expectOne('/api/session/offered-sign-in')
      .flush(SIGNED_IN, { status: 201, statusText: 'Created' });
    await signingIn;

    expect(local).not.toHaveBeenCalled();
  });
});
