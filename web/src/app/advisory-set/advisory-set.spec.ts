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
    changedAdvisoryCount: 1,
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

  function link(fixture: ComponentFixture<AdvisorySet>, name: string) {
    return Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('a')).find(
      (anchor) => anchor.textContent?.trim() === name,
    );
  }

  it('reads what the advisory set changed through the template the home offers', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('Advisory set 42');
    expect(text(fixture)).toContain('What changed across every feed since advisory set 41.');
  });

  it('leads back to the list of every advisory', async () => {
    const fixture = await opened();

    expect(link(fixture, 'See every advisory')?.getAttribute('href')).toBe('/advisories');
  });

  it('says the first advisory set changed everything before it', async () => {
    const fixture = await opened(changes({ previous: 0 }));

    expect(text(fixture)).toContain('The first advisory set this install committed.');
  });

  it('lists each advisory the set changed, by its feed', async () => {
    const fixture = await opened();

    expect(section(fixture, 'changed')).toMatch(/GHSA-0000-0000-0001.*npm/);
  });

  const FIRST_HUNDRED = Array.from({ length: 100 }, (_, n) => ({
    feed: 'npm',
    id: `GHSA-0000-0000-${String(n).padStart(4, '0')}`,
  }));

  it.each([
    [101, 'and 1 more advisory, not listed here'],
    [41_350, 'and 41,250 more advisories, not listed here'],
  ])('counts the advisories a large set changed beyond those it lists: %i', async (count, said) => {
    const fixture = await opened(
      changes({ changedAdvisories: FIRST_HUNDRED, changedAdvisoryCount: count }),
    );

    const items = (fixture.nativeElement as HTMLElement).querySelectorAll(
      '[aria-labelledby="changed"] li',
    );
    expect([items.length, items[100]?.textContent?.replace(/\s+/g, ' ').trim()]).toEqual([
      101,
      said,
    ]);
  });

  it('says nothing more of a set that changed no more than it lists', async () => {
    const fixture = await opened(
      changes({ changedAdvisories: FIRST_HUNDRED, changedAdvisoryCount: 100 }),
    );

    expect(section(fixture, 'changed')).not.toContain('not listed here');
  });

  it('lists each released artefact that became non-compliant, and leads to its refusal', async () => {
    const fixture = await opened();

    expect(section(fixture, 'became')).toMatch(/releases\/app.*sha256:abababababab.*no-critical/);
    expect(link(fixture, 'See the refusal')?.getAttribute('href')).toBe('/denials/dn_0190');
  });

  it('leads from each artefact that became non-compliant to its page', async () => {
    const fixture = await opened();

    expect(link(fixture, 'sha256:abababababab')?.getAttribute('href')).toBe(`/artefacts/${DIGEST}`);
  });

  it('leads from each advisory it changed to what that advisory affects', async () => {
    const fixture = await opened();

    expect(link(fixture, 'GHSA-0000-0000-0001')?.getAttribute('href')).toBe(
      '/affected/GHSA-0000-0000-0001',
    );
  });

  it('says no released artefact became non-compliant when none did', async () => {
    const fixture = await opened(changes({ becameNonCompliant: [] }));

    expect(section(fixture, 'became')).toContain(
      'No released artefact became non-compliant under it.',
    );
  });

  it('says how fresh each feed is', async () => {
    const fixture = await opened();

    expect(section(fixture, 'feeds')).toMatch(/Debian.*advisories as of 2026-12-07 11:30 UTC/);
  });

  it('says no advisory set is known by the version when the server knows none', async () => {
    const fixture = await opened(
      { type: 'about:blank', detail: 'No advisory set is known by this version.', status: 404 },
      NOT_FOUND,
    );

    expect(text(fixture)).toContain('No advisory set is known by this version.');
  });

  it('says it cannot be read for now when the home cannot be read', async () => {
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(AdvisorySet);
    fixture.componentRef.setInput('version', '42');
    fixture.detectChanges();
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'The advisory set cannot be read for now. Try again in a moment.',
    );
  });
});
