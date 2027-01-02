import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { Session } from '@core/session/session';
import { Topbar } from './topbar';
import { pressWhileBusy } from '@shared/sending.testing';

@Component({ template: '' })
class Screen {}

const UNAUTHORIZED = { status: 401, statusText: 'Unauthorized' };

describe('Topbar', () => {
  let server: HttpTestingController;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [Topbar],
      providers: [
        provideRouter([{ path: '**', component: Screen }]),
        provideHttpClient(),
        provideHttpClientTesting(),
      ],
    }).compileComponents();
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(Session).load();
    server.expectOne('/api/session').flush({
      principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' },
      affordances: {
        secondFactors: { method: 'GET', href: '/api/second-factors' },
        tokens: { method: 'GET', href: '/api/tokens' },
        signOut: { method: 'DELETE', href: '/api/session/offered-sign-out' },
      },
    });
    await loading;
  });

  afterEach(() => server.verify());

  async function opened() {
    const fixture = TestBed.createComponent(Topbar);
    await fixture.whenStable();
    return fixture;
  }

  it('names the product with a link home to the overview', async () => {
    const fixture = await opened();
    const home = (fixture.nativeElement as HTMLElement).querySelector('a');

    expect(home?.textContent?.trim()).toBe('Vauban');
    expect(home?.getAttribute('href')).toBe('/');
  });

  it('offers no application to switch to', async () => {
    const fixture = await opened();
    const buttons = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('button'));

    expect(buttons.map((button) => button.textContent?.trim())).not.toContain('Vauban');
  });

  it('leaves the page heading to the screen', async () => {
    const fixture = await opened();

    expect((fixture.nativeElement as HTMLElement).querySelector('h1')).toBeNull();
  });

  it('names the signed-in principal', async () => {
    const fixture = await opened();

    expect(
      (fixture.nativeElement as HTMLElement).querySelector('[aria-label="Signed in as alex"]'),
    ).not.toBeNull();
  });

  it('says whom the person is signed in as at the head of the account menu, the name whole', async () => {
    const fixture = await opened();

    (fixture.nativeElement as HTMLElement)
      .querySelector<HTMLButtonElement>('[aria-label="Signed in as alex"]')!
      .click();
    await fixture.whenStable();
    const menu = document.querySelector('[role="menu"]');

    expect(menu?.firstElementChild?.textContent?.trim()).toBe('Signed in as alex');
  });

  it("leads to the principal's second factors, as the session offers", async () => {
    const fixture = await opened();

    (fixture.nativeElement as HTMLElement)
      .querySelector<HTMLButtonElement>('[aria-label="Signed in as alex"]')!
      .click();
    await fixture.whenStable();
    const entry = Array.from(document.querySelectorAll('[role="menuitem"]')).find(
      (item) => item.textContent?.trim() === 'Your second factors',
    );

    expect(entry?.getAttribute('href')).toBe('/settings/second-factors');
  });

  it('leads to getting set up, as the session offers its tokens', async () => {
    const fixture = await opened();

    (fixture.nativeElement as HTMLElement)
      .querySelector<HTMLButtonElement>('[aria-label="Signed in as alex"]')!
      .click();
    await fixture.whenStable();
    const entry = Array.from(document.querySelectorAll('[role="menuitem"]')).find(
      (item) => item.textContent?.trim() === 'Get set up',
    );

    expect(entry?.getAttribute('href')).toBe('/settings/tokens');
  });

  it('says on the person’s menu that signing out waits, and opens it no more', async () => {
    const fixture = await opened();
    const menu = (fixture.nativeElement as HTMLElement).querySelector<HTMLButtonElement>(
      '[aria-label="Signed in as alex"]',
    )!;
    menu.click();
    await fixture.whenStable();

    Array.from(document.querySelectorAll<HTMLButtonElement>('[role="menuitem"]'))
      .find((item) => item.textContent?.trim() === 'Sign out')!
      .click();
    await fixture.whenStable();
    pressWhileBusy(menu);
    await fixture.whenStable();

    expect(document.querySelector('[role="menuitem"]')).toBeNull();
    server.expectOne({ method: 'DELETE', url: '/api/session/offered-sign-out' });
  });

  it('signs out through the sign-out the server offered, then goes to sign in', async () => {
    const fixture = await opened();

    (fixture.nativeElement as HTMLElement)
      .querySelector<HTMLButtonElement>('[aria-label="Signed in as alex"]')!
      .click();
    await fixture.whenStable();
    Array.from(document.querySelectorAll<HTMLButtonElement>('[role="menuitem"]'))
      .find((item) => item.textContent?.trim() === 'Sign out')!
      .click();
    server
      .expectOne({ method: 'DELETE', url: '/api/session/offered-sign-out' })
      .flush(null, { status: 204, statusText: 'No Content' });
    server.expectOne('/api/session').flush(
      {
        type: 'urn:vauban:problem:session-required',
        detail: 'Sign in to continue.',
        status: 401,
        affordances: { signIn: { method: 'POST', href: '/api/session' } },
      },
      UNAUTHORIZED,
    );
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();

    expect(TestBed.inject(Router).url).toBe('/login');
  });
});
