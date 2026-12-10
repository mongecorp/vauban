import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Denial } from './denial';

const TEMPLATE = { method: 'GET', href: '/api/denials/{reference}' };
const REFERENCE = 'dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f6';
const ARTEFACT = 'sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e';
const OPENSSL = 'pkg:deb/debian/openssl@3.0.9-1';
const WAIVE = {
  method: 'POST',
  href: '/api/waivers',
  prefill: {
    advisory: 'CVE-2026-1234',
    repository: 'team-a/api',
    scope: { kind: 'finding', artefact: ARTEFACT, component: OPENSSL },
  },
};

function denial(overrides: object = {}) {
  return {
    reference: REFERENCE,
    rule: 'no-critical',
    ruleAuthor: 'bob',
    ruleModifiedAt: '2026-12-01T09:00:00Z',
    advisory: 'CVE-2026-1234',
    severity: 'critical',
    component: OPENSSL,
    path: '/var/lib/dpkg/status',
    fixedVersion: '3.0.13-1',
    artefact: ARTEFACT,
    repository: 'team-a/api',
    advisorySet: 42,
    standing: { state: 'stands' },
    links: { self: { method: 'GET', href: `/api/denials/${REFERENCE}` }, waive: null },
    ...overrides,
  };
}

const OK = { status: 200, statusText: 'OK' };

describe('Denial', () => {
  let server: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { denial: TEMPLATE } });
    await loading;
  });

  afterEach(() => server.verify());

  async function settled(fixture: ComponentFixture<Denial>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  async function opened(answer: object = denial()) {
    const fixture = TestBed.createComponent(Denial);
    fixture.componentRef.setInput('reference', REFERENCE);
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: `/api/denials/${REFERENCE}` }).flush(answer, OK);
    await settled(fixture);
    return fixture;
  }

  function page(fixture: ComponentFixture<Denial>): string {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  function fact(fixture: ComponentFixture<Denial>, term: string) {
    return Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('dt'))
      .find((candidate) => candidate.textContent?.trim() === term)
      ?.nextElementSibling?.textContent?.trim();
  }

  it('reads the denial at the address the home’s template gives for its reference', async () => {
    const fixture = await opened();

    expect(page(fixture)).toContain(REFERENCE);
  });

  it('says which rule refused, the finding behind it, and who set the rule when', async () => {
    const fixture = await opened();

    expect(fact(fixture, 'Rule')).toBe('no-critical, set by bob on 2026-12-01 09:00 UTC');
    expect(fact(fixture, 'Advisory')).toBe('CVE-2026-1234 (Critical)');
    expect(fact(fixture, 'Component')).toBe(OPENSSL);
    expect(fact(fixture, 'Found at')).toBe('/var/lib/dpkg/status');
    expect(fact(fixture, 'Repository')).toBe('team-a/api');
  });

  it('names the version that fixes the finding when one is known', async () => {
    const fixture = await opened();

    expect(fact(fixture, 'Fix')).toBe('Upgrade to 3.0.13-1');
  });

  it('says no fix is known when none is', async () => {
    const fixture = await opened(denial({ fixedVersion: null }));

    expect(fact(fixture, 'Fix')).toBe('No fixed version is known yet');
  });

  it('says the refusal still stands', async () => {
    const fixture = await opened();

    expect(page(fixture)).toContain('This refusal still stands.');
  });

  it('marks a superseded refusal and says what the artefact’s verdict is now', async () => {
    const fixture = await opened(
      denial({
        standing: { state: 'superseded', current: { verdict: 'compliant', advisorySet: 57 } },
      }),
    );

    expect(page(fixture)).toContain(
      'Superseded: against advisory set 57 the artefact is now compliant.',
    );
  });

  it('leads from the verdict that superseded it to the advisory set behind it', async () => {
    const fixture = await opened(
      denial({
        standing: { state: 'superseded', current: { verdict: 'compliant', advisorySet: 57 } },
      }),
    );

    const link = (fixture.nativeElement as HTMLElement).querySelector<HTMLAnchorElement>(
      'a[href^="/supply/advisories/"]',
    );
    expect(link?.textContent?.trim()).toBe('advisory set 57');
    expect(link?.getAttribute('href')).toBe('/supply/advisories/57');
  });

  it('says when no verdict is held for the artefact now', async () => {
    const fixture = await opened(denial({ standing: { state: 'unknown' } }));

    expect(page(fixture)).toContain('No verdict is held for this artefact now.');
  });

  it('renders no waiver action at all to a person who may not waive', async () => {
    const fixture = await opened();

    expect((fixture.nativeElement as HTMLElement).querySelector('form')).toBeNull();
    expect((fixture.nativeElement as HTMLElement).querySelector('button')).toBeNull();
  });

  it('grants the waiver the server offers, prefilled with the finding, once justified and dated', async () => {
    const fixture = await opened(
      denial({
        links: { self: { method: 'GET', href: `/api/denials/${REFERENCE}` }, waive: WAIVE },
      }),
    );
    const element = fixture.nativeElement as HTMLElement;
    const justification = element.querySelector('#waiver-justification') as HTMLTextAreaElement;
    justification.value = 'Not reachable from the service';
    justification.dispatchEvent(new Event('input'));
    const expires = element.querySelector('#waiver-expires') as HTMLInputElement;
    expires.value = '2027-01-05';
    expires.dispatchEvent(new Event('input'));
    fixture.detectChanges();

    (element.querySelector('form button[type="submit"]') as HTMLButtonElement).click();
    const granted = server.expectOne({ method: 'POST', url: '/api/waivers' });
    granted.flush({}, { status: 201, statusText: 'Created' });
    await settled(fixture);

    expect(granted.request.body).toEqual({
      ...WAIVE.prefill,
      justification: 'Not reachable from the service',
      expiresAt: '2027-01-05T00:00:00Z',
    });
    expect(page(fixture)).toContain('Waiver granted.');
  });

  it('shows the server refusing to resolve the reference, in place', async () => {
    const fixture = TestBed.createComponent(Denial);
    fixture.componentRef.setInput('reference', REFERENCE);
    fixture.detectChanges();
    server.expectOne(`/api/denials/${REFERENCE}`).flush(
      {
        type: 'urn:vauban:problem:denial-unknown',
        detail: 'No denial you may read is known under this reference.',
        status: 404,
      },
      { status: 404, statusText: 'Not Found' },
    );
    await settled(fixture);

    expect(page(fixture)).toContain('No denial you may read is known under this reference.');
  });
});
