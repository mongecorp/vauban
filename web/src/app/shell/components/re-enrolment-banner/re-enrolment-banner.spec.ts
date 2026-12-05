import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { Session } from '@core/session/session';
import { ReEnrolmentBanner } from './re-enrolment-banner';

const SECOND_FACTORS = { method: 'GET', href: '/api/second-factors' };

function signedIn(reEnrolment: object | null) {
  return {
    principal: { id: '0190c8f0-0000-7000-8000-000000000001', name: 'alex' },
    reEnrolment,
    affordances: {
      secondFactors: SECOND_FACTORS,
      signOut: { method: 'DELETE', href: '/api/session' },
    },
  };
}

describe('ReEnrolmentBanner', () => {
  let server: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideRouter([]), provideHttpClient(), provideHttpClientTesting()],
    });
    server = TestBed.inject(HttpTestingController);
  });

  afterEach(() => server.verify());

  async function heldSession(view: object) {
    const loading = TestBed.inject(Session).load();
    server.expectOne('/api/session').flush(view);
    await loading;
  }

  async function opened(view: object) {
    await heldSession(view);
    const fixture = TestBed.createComponent(ReEnrolmentBanner);
    await fixture.whenStable();
    return fixture;
  }

  function text(fixture: ComponentFixture<ReEnrolmentBanner>) {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  it('invites enrolling again after a recovery-code sign-in, with the codes left', async () => {
    const fixture = await opened(signedIn({ recoveryCodesLeft: 7, secondFactors: SECOND_FACTORS }));
    const link = (fixture.nativeElement as HTMLElement).querySelector('a');

    expect(text(fixture)).toContain('You signed in with a recovery code');
    expect(text(fixture)).toContain('7 are left');
    expect(link?.textContent?.trim()).toBe('Your second factors');
    expect(link?.getAttribute('href')).toBe('/supply/settings/second-factors');
  });

  it('says so when one code is left', async () => {
    const fixture = await opened(signedIn({ recoveryCodesLeft: 1, secondFactors: SECOND_FACTORS }));

    expect(text(fixture)).toContain('1 is left');
  });

  it('shows nothing when the session invites nothing', async () => {
    const fixture = await opened(signedIn(null));

    expect(text(fixture).trim()).toBe('');
  });

  it('leaves when the person says not now', async () => {
    const fixture = await opened(signedIn({ recoveryCodesLeft: 7, secondFactors: SECOND_FACTORS }));

    (fixture.nativeElement as HTMLElement).querySelector('button')!.click();
    await fixture.whenStable();

    expect(text(fixture).trim()).toBe('');
  });

  it('leaves once the session no longer invites, as after enrolling a factor', async () => {
    const fixture = await opened(signedIn({ recoveryCodesLeft: 7, secondFactors: SECOND_FACTORS }));

    await heldSession(signedIn(null));
    await fixture.whenStable();

    expect(text(fixture).trim()).toBe('');
  });
});
