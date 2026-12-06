import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Session } from './session';
import { endsSessionOnUnauthorized } from './session-ended.interceptor';

@Component({ template: '' })
class Screen {}

const UNAUTHORIZED = { status: 401, statusText: 'Unauthorized' };

const SIGNED_IN = {
  principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' },
  affordances: {
    secondFactors: { method: 'GET', href: '/api/second-factors' },
    tokens: { method: 'GET', href: '/api/tokens' },
    signOut: { method: 'DELETE', href: '/api/session' },
  },
};

const SIGNED_OUT = {
  type: 'urn:vauban:problem:session-required',
  detail: 'Sign in to continue.',
  status: 401,
  affordances: { signIn: { method: 'POST', href: '/api/session' } },
};

const SESSION_REQUIRED = {
  type: 'urn:vauban:problem:session-required',
  detail: 'Sign in to continue.',
  status: 401,
};

describe('endsSessionOnUnauthorized', () => {
  let server: HttpTestingController;
  let router: Router;
  let session: Session;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(withInterceptors([endsSessionOnUnauthorized])),
        provideHttpClientTesting(),
        provideRouter([{ path: '**', component: Screen }]),
      ],
    });
    server = TestBed.inject(HttpTestingController);
    router = TestBed.inject(Router);
    session = TestBed.inject(Session);
    await router.navigateByUrl('/supply/findings?severity=critical');
  });

  afterEach(() => server.verify());

  async function signedIn() {
    const loading = session.load();
    server.expectOne('/api/session').flush(SIGNED_IN);
    await loading;
  }

  function answered(url: string, status: number) {
    const answer = firstValueFrom(TestBed.inject(HttpClient).get(url)).catch((refusal) => refusal);
    server.expectOne(url).flush(SESSION_REQUIRED, { status, statusText: 'Refused' });
    return answer;
  }

  it('ends the session and goes to sign in, carrying the URL it was on, on a 401 from the API', async () => {
    await signedIn();

    await answered('/api/artefacts', 401);
    server.expectOne('/api/session').flush(SIGNED_OUT, UNAUTHORIZED);
    await new Promise((settled) => setTimeout(settled));

    expect(session.state().status).toBe('anonymous');
    expect(router.url).toBe(
      '/login?return=%2Fsupply%2Ffindings%3Fseverity%3Dcritical&session=ended',
    );
  });

  it('still answers the 401 to whoever asked', async () => {
    await signedIn();

    const refusal = await answered('/api/artefacts', 401);
    server.expectOne('/api/session').flush(SIGNED_OUT, UNAUTHORIZED);

    expect(refusal.status).toBe(401);
  });

  it('leaves a session that was never there alone', async () => {
    await answered('/api/session', 401);

    expect(router.url).toBe('/supply/findings?severity=critical');
  });

  it('leaves the session alone on any other refusal', async () => {
    await signedIn();

    await answered('/api/artefacts', 403);

    expect(session.state().status).toBe('authenticated');
    expect(router.url).toBe('/supply/findings?severity=critical');
  });

  it('leaves the session alone on a 401 from outside the API', async () => {
    await signedIn();

    await answered('/registry/v2/', 401);

    expect(session.state().status).toBe('authenticated');
    expect(router.url).toBe('/supply/findings?severity=critical');
  });

  it('does not take a sign-out for a session that ended', async () => {
    await signedIn();

    const signingOut = session.signOut();
    server.expectOne({ method: 'DELETE', url: '/api/session' }).flush(null, {
      status: 204,
      statusText: 'No Content',
    });
    server.expectOne({ method: 'GET', url: '/api/session' }).flush(SIGNED_OUT, UNAUTHORIZED);
    await signingOut;
    await new Promise((settled) => setTimeout(settled));

    expect(router.url).toBe('/supply/findings?severity=critical');
  });
});
