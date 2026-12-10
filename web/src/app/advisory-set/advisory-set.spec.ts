import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { AdvisorySet } from './advisory-set';

const TEMPLATE = { method: 'GET', href: '/api/advisory-sets/{version}/changes' };
const FEEDS = { method: 'GET', href: '/api/advisory-feeds' };
const DIGEST = `sha256:${'ab'.repeat(32)}`;

const OK = { status: 200, statusText: 'OK' };
const NOT_FOUND = { status: 404, statusText: 'Not Found' };

function changes(overrides: object = {}) {
  return {
    advisorySet: 42,
    previous: 41,
    changedAdvisories: [{ feed: 'npm', id: 'GHSA-0000-0000-0001' }],
    becameNonCompliant: [
      {
        repository: 'releases/app',
        artefactDigest: DIGEST,
        rule: 'no-critical',
        denialReference: 'dn_0190',
        links: { denial: { method: 'GET', href: '/api/denials/dn_0190' } },
      },
    ],
    ...overrides,
  };
}

const FEEDS_VIEW = {
  advisorySet: { version: 42, committedAt: '2026-12-07T11:30:00Z' },
  feeds: [{ name: 'Debian', lastRefreshedAt: '2026-12-07T11:30:00Z' }],
};

describe('AdvisorySet', () => {
  let server: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server
      .expectOne('/api')
      .flush({ affordances: { advisorySet: TEMPLATE, advisoryFeeds: FEEDS } });
    await loading;
  });

  afterEach(() => server.verify());

  async function settled(fixture: ComponentFixture<AdvisorySet>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  async function opened(answer: object = changes(), status = OK) {
    const fixture = TestBed.createComponent(AdvisorySet);
    fixture.componentRef.setInput('version', '42');
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: '/api/advisory-sets/42/changes' }).flush(answer, status);
    server.expectOne({ method: 'GET', url: FEEDS.href }).flush(FEEDS_VIEW, OK);
    await settled(fixture);
    return fixture;
  }

  function text(fixture: ComponentFixture<AdvisorySet>): string {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  function section(fixture: ComponentFixture<AdvisorySet>, id: string): string {
    return (
      (fixture.nativeElement as HTMLElement)
        .querySelector(`[aria-labelledby="${id}"]`)
        ?.textContent?.replace(/\s+/g, ' ') ?? ''
    );
  }

  it('reads what the advisory set changed through the template the home offers', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('Advisory set 42');
    expect(text(fixture)).toContain('What changed since advisory set 41.');
  });

  it('says the first advisory set changed everything before it', async () => {
    const fixture = await opened(changes({ previous: 0 }));

    expect(text(fixture)).toContain('The first advisory set this install committed.');
  });

  it('lists each advisory the set changed, by its feed', async () => {
    const fixture = await opened();

    expect(section(fixture, 'changed')).toMatch(/GHSA-0000-0000-0001.*npm/);
  });

  it('lists each released artefact that became non-compliant, and leads to its refusal', async () => {
    const fixture = await opened();

    expect(section(fixture, 'became')).toMatch(/releases\/app.*sha256:abababababab.*no-critical/);
    const link = (fixture.nativeElement as HTMLElement).querySelector<HTMLAnchorElement>(
      '[aria-labelledby="became"] a',
    );
    expect(link?.getAttribute('href')).toBe('/supply/denials/dn_0190');
  });

  it('says no released artefact became non-compliant when none did', async () => {
    const fixture = await opened(changes({ becameNonCompliant: [] }));

    expect(section(fixture, 'became')).toContain(
      'No released artefact became non-compliant under it.',
    );
  });

  it('says how fresh each feed is', async () => {
    const fixture = await opened();

    expect(section(fixture, 'feeds')).toMatch(/Debian.*last refreshed 2026-12-07 11:30 UTC/);
  });

  it('says no advisory set is known by the version when the server knows none', async () => {
    const fixture = await opened(
      { type: 'about:blank', detail: 'No advisory set is known by this version.', status: 404 },
      NOT_FOUND,
    );

    expect(text(fixture)).toContain('No advisory set is known by this version.');
  });
});
