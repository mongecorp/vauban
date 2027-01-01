import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { admitsTheAuthenticated, isSignedIn } from './authenticated.guard';
import { Session } from './session';

@Component({ template: '' })
class Screen {}

@Component({ selector: 'vb-unknown-in-the-frame', template: '' })
class UnknownInTheFrame {}

@Component({ selector: 'vb-unknown-beside-sign-in', template: '' })
class UnknownBesideSignIn {}

const UNAUTHORIZED = { status: 401, statusText: 'Unauthorized' };

describe('admitsTheAuthenticated', () => {
  let server: HttpTestingController;
  let router: Router;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([
          { path: 'login', component: Screen },
          {
            path: '',
            canActivate: [admitsTheAuthenticated],
            children: [
              { path: '', component: Screen },
              { path: 'artefacts', component: Screen },
              { path: '**', canMatch: [isSignedIn], component: UnknownInTheFrame },
            ],
          },
          { path: '**', component: UnknownBesideSignIn },
        ]),
      ],
    });
    server = TestBed.inject(HttpTestingController);
    router = TestBed.inject(Router);
  });

  afterEach(() => server.verify());

  function shown() {
    let page = router.routerState.snapshot.root;
    while (page.firstChild) {
      page = page.firstChild;
    }
    return page.component;
  }

  async function sessionAnswered(body: object, options?: { status: number; statusText: string }) {
    const loading = TestBed.inject(Session).load();
    server.expectOne('/api/session').flush(body, options);
    await loading;
  }

  it('admits an authenticated session', async () => {
    await sessionAnswered({
      principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' },
      affordances: {
        secondFactors: { method: 'GET', href: '/api/second-factors' },
        tokens: { method: 'GET', href: '/api/tokens' },
        signOut: { method: 'DELETE', href: '/api/session' },
      },
    });

    await router.navigateByUrl('/artefacts');

    expect(router.url).toBe('/artefacts');
  });

  it('sends a signed-out visitor to sign in, carrying the URL it asked for', async () => {
    await sessionAnswered(
      {
        type: 'urn:vauban:problem:session-required',
        detail: 'Sign in to continue.',
        status: 401,
        affordances: { signIn: { method: 'POST', href: '/api/session' } },
      },
      UNAUTHORIZED,
    );

    await router.navigateByUrl('/artefacts?repository=team-a');

    expect(router.url).toBe('/login?return=%2Fartefacts%3Frepository%3Dteam-a');
  });

  it('keeps a signed-out visitor at an address the frame does not answer', async () => {
    await sessionAnswered(
      {
        type: 'urn:vauban:problem:session-required',
        detail: 'Sign in to continue.',
        status: 401,
        affordances: { signIn: { method: 'POST', href: '/api/session' } },
      },
      UNAUTHORIZED,
    );

    await router.navigateByUrl('/no-such-screen');

    expect(router.url).toBe('/no-such-screen');
    expect(shown()).toBe(UnknownBesideSignIn);
  });

  it('shows a signed-in person an address nothing answers inside the frame', async () => {
    await sessionAnswered({
      principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' },
      affordances: {
        secondFactors: { method: 'GET', href: '/api/second-factors' },
        tokens: { method: 'GET', href: '/api/tokens' },
        signOut: { method: 'DELETE', href: '/api/session' },
      },
    });

    await router.navigateByUrl('/no-such-screen');

    expect(router.url).toBe('/no-such-screen');
    expect(shown()).toBe(UnknownInTheFrame);
  });

  it('keeps a session pending its second factor out', async () => {
    await sessionAnswered(
      {
        type: 'urn:vauban:problem:second-factor-required',
        detail: 'Enter a code from your authenticator.',
        status: 401,
        affordances: {
          signOut: { method: 'DELETE', href: '/api/session' },
          useRecoveryCode: { method: 'POST', href: '/api/session/recovery-code' },
        },
      },
      UNAUTHORIZED,
    );

    await router.navigateByUrl('/');

    expect(router.url).toBe('/login?return=%2F');
  });

  it('keeps out while the session is unknown, without asking the server', async () => {
    await router.navigateByUrl('/');

    expect(router.url).toBe('/login?return=%2F');
    server.expectNone('/api/session');
  });
});
