import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { Session } from '@core/session/session';
import { NoSuchPage } from './no-such-page';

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

describe('NoSuchPage', () => {
  let server: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([{ path: '**', component: NoSuchPage }]),
      ],
    });
    server = TestBed.inject(HttpTestingController);
  });

  afterEach(() => server.verify());

  async function opened(session: object, status = 200) {
    const loading = TestBed.inject(Session).load();
    server
      .expectOne('/api/session')
      .flush(session, { status, statusText: status === 200 ? 'OK' : 'Unauthorized' });
    await loading;
    const harness = await RouterTestingHarness.create();
    await harness.navigateByUrl('/supply/no-such-screen?view=old');
    return harness.routeNativeElement as HTMLElement;
  }

  function link(page: HTMLElement) {
    return page.querySelector('a') as HTMLAnchorElement;
  }

  it('says there is no such page, and nothing is at the address typed', async () => {
    const page = await opened(SIGNED_IN);

    expect(page.querySelector('h1')?.textContent?.trim()).toBe('No such page');
    expect(page.querySelector('code')?.textContent).toBe('/supply/no-such-screen?view=old');
    expect(page.textContent?.replace(/\s+/g, ' ')).toContain(
      'Nothing is at /supply/no-such-screen?view=old.',
    );
  });

  it('leads a signed-in person to the overview', async () => {
    const page = await opened(SIGNED_IN);

    expect(link(page).textContent?.trim()).toBe('Overview');
    expect(link(page).getAttribute('href')).toBe('/supply');
  });

  it('leads a signed-out visitor to sign in', async () => {
    const page = await opened(SIGNED_OUT, 401);

    expect(link(page).textContent?.trim()).toBe('Sign in');
    expect(link(page).getAttribute('href')).toBe('/login');
  });
});
