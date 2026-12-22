import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Findings } from './findings';

const FINDINGS = { method: 'GET', href: '/api/findings' };
const OVERVIEW = { method: 'GET', href: '/api/overview' };
const NEXT = { method: 'GET', href: '/api/findings?after=eyJh' };
const OK = { status: 200, statusText: 'OK' };
const REFRESHED = '2026-12-16T00:46:12Z';

function advisory(id: string, overrides: object = {}) {
  return {
    advisory: id,
    feed: 'osv',
    severity: 'HIGH',
    isFixAvailable: true,
    affectedHoldings: 892,
    released: 34,
    waived: 1,
    links: {},
    ...overrides,
  };
}

function page(overrides: object = {}) {
  return {
    advisorySet: 42,
    refreshedAt: REFRESHED,
    advisories: [advisory('CVE-2025-9902'), advisory('CVE-2026-1234')],
    next: null,
    ...overrides,
  };
}

function healthy() {
  return { health: { degraded: [] }, sinceYesterday: null };
}

describe('Findings', () => {
  let server: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { findings: FINDINGS, overview: OVERVIEW } });
    await loading;
  });

  afterEach(() => server.verify());

  async function settled(fixture: ComponentFixture<Findings>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  async function opened(answer: object = page(), overview: object = healthy()) {
    const fixture = TestBed.createComponent(Findings);
    fixture.detectChanges();
    server.expectOne(FINDINGS.href).flush(answer, OK);
    server.expectOne(OVERVIEW.href).flush(overview, OK);
    await settled(fixture);
    return fixture;
  }

  function text(fixture: ComponentFixture<Findings>) {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  function rows() {
    return Array.from(document.querySelectorAll('tbody tr')).map((row) =>
      Array.from(row.querySelectorAll('th, td')).map((cell) =>
        (cell.textContent ?? '').replace(/\s+/g, ' ').trim(),
      ),
    );
  }

  function button(name: string) {
    return Array.from(document.querySelectorAll<HTMLButtonElement>('button')).find(
      (each) => each.textContent?.trim() === name,
    );
  }

  it('lists one row per advisory, in the order the server sends', async () => {
    await opened();

    expect(rows().map((row) => row[0])).toEqual(['CVE-2025-9902 osv', 'CVE-2026-1234 osv']);
  });

  it('says severity, the counts and whether a fix is published in words', async () => {
    await opened();

    expect(rows()[0]).toEqual([
      'CVE-2025-9902 osv',
      'High',
      '892',
      '34',
      'Published',
      '1 waived of 34 released',
    ]);
  });

  it('says a severity the feed does not state is not stated, and a fix none published', async () => {
    await opened(
      page({ advisories: [advisory('GHSA-4xq2', { severity: null, isFixAvailable: false })] }),
    );

    expect([rows()[0][1], rows()[0][4]]).toEqual(['Not stated', 'None published']);
  });

  it('says in UTC since when every feed was refreshed, whatever offset the instant is sent at', async () => {
    const fixture = await opened(page({ refreshedAt: '2026-12-16T02:46:00+02:00' }));

    expect(text(fixture)).toContain('every feed refreshed since 2026-12-16 00:46 UTC');
  });

  it('says which advisory set it is as of, and since when every feed was refreshed', async () => {
    const fixture = await opened();

    expect([
      text(fixture).includes(
        'As of advisory set 42 · every feed refreshed since 2026-12-16 00:46 UTC',
      ),
      document.querySelector('a[href="/supply/advisories/42"]')?.textContent?.trim(),
    ]).toEqual([true, 'advisory set 42']);
  });

  it('says no feed has synced yet before the first sync', async () => {
    const fixture = await opened(page({ refreshedAt: null }));

    expect(text(fixture)).toContain('As of advisory set 42 · no feed has synced yet');
  });

  it('names the advisory set when nothing is found', async () => {
    const fixture = await opened(page({ advisories: [] }));

    expect(text(fixture)).toContain(
      'No findings across the repositories you can read, as of advisory set 42.',
    );
  });

  it('reads the next page through the link the page offers, below the rows shown', async () => {
    const fixture = await opened(page({ next: NEXT }));

    button('Show more')?.click();
    server.expectOne(NEXT.href).flush(page({ advisories: [advisory('GHSA-0003')] }), OK);
    await settled(fixture);

    expect(rows().map((row) => row[0])).toEqual([
      'CVE-2025-9902 osv',
      'CVE-2026-1234 osv',
      'GHSA-0003 osv',
    ]);
  });

  it('keeps the rows shown when the next page was read against a newer advisory set', async () => {
    const fixture = await opened(page({ next: NEXT }));

    button('Show more')?.click();
    server
      .expectOne(NEXT.href)
      .flush(page({ advisorySet: 43, advisories: [advisory('GHSA-0003')] }), OK);
    await settled(fixture);

    expect([
      rows().length,
      text(fixture).includes(
        'Advisory set 43 was committed while this list was read, so the next rows would be counted against another set. The rows above stay as of advisory set 42.',
      ),
      !!button('Read from the start, as of advisory set 43'),
    ]).toEqual([2, true, true]);
  });

  it('reads from the start again when asked, as of the newer advisory set', async () => {
    const fixture = await opened(page({ next: NEXT }));
    button('Show more')?.click();
    server.expectOne(NEXT.href).flush(page({ advisorySet: 43 }), OK);
    await settled(fixture);

    button('Read from the start, as of advisory set 43')?.click();
    server
      .expectOne(FINDINGS.href)
      .flush(page({ advisorySet: 43, advisories: [advisory('GHSA-0003')] }), OK);
    await settled(fixture);

    expect([rows().map((row) => row[0]), text(fixture).includes('As of advisory set 43')]).toEqual([
      ['GHSA-0003 osv'],
      true,
    ]);
  });

  it('says the findings cannot be read when the server refuses', async () => {
    const fixture = TestBed.createComponent(Findings);
    fixture.detectChanges();
    server.expectOne(FINDINGS.href).flush(null, { status: 503, statusText: 'Service Unavailable' });
    server.expectOne(OVERVIEW.href).flush(healthy(), OK);
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'The findings cannot be read for now. Try again in a moment.',
    );
  });

  it('says the findings cannot be read when the home cannot be read', async () => {
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(Findings);
    fixture.detectChanges();
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'The findings cannot be read for now. Try again in a moment.',
    );
  });

  it('warns while the advisory feeds are stale', async () => {
    const fixture = await opened(page(), {
      health: {
        degraded: [{ layer: 'advisoryFeeds', forSeconds: null }],
      },
      sinceYesterday: null,
    });

    expect(text(fixture)).toContain('Degraded: advisory feeds');
  });

  describe('a row expanded', () => {
    const AFFECTED = { method: 'GET', href: '/api/advisories/CVE-2025-9902/affected' };
    const MORE_AFFECTED = { method: 'GET', href: '/api/advisories/CVE-2025-9902/affected?after=x' };
    const RELEASED_DIGEST = `sha256:${'4f2a9c0e'.repeat(8)}`;
    const HELD_DIGEST = `sha256:${'b1d6'.repeat(16)}`;

    function held(digest: string, isReleased: boolean, repositories: string[]) {
      return {
        digest,
        isReleased,
        repositories,
        advisories: [{ feed: 'osv', id: 'CVE-2025-9902' }],
      };
    }

    function affected(artefacts: object[], next: object | null = null) {
      return {
        advisories: [{ feed: 'osv', id: 'CVE-2025-9902', isWithdrawn: false }],
        affected: { count: artefacts.length, artefacts, links: { next } },
        undetermined: { count: 0, causes: [], artefacts: [], links: { next: null } },
        unaffected: { count: 0 },
      };
    }

    function expandable() {
      return page({
        advisories: [
          advisory('CVE-2025-9902', { links: { affected: AFFECTED } }),
          advisory('CVE-2026-1234'),
        ],
      });
    }

    function disclosure(name: string) {
      return Array.from(document.querySelectorAll<HTMLButtonElement>('tbody button')).find((each) =>
        each.textContent?.trim().startsWith(name),
      );
    }

    async function expanded(
      answer: object = affected([
        held(RELEASED_DIGEST, true, ['released/app', 'mirror/app']),
        held(HELD_DIGEST, false, ['team/app']),
      ]),
    ) {
      const fixture = await opened(expandable());
      disclosure('CVE-2025-9902')?.click();
      fixture.detectChanges();
      server.expectOne(AFFECTED.href).flush(answer, OK);
      await settled(fixture);
      return fixture;
    }

    function artefactLinks() {
      return Array.from(document.querySelectorAll<HTMLAnchorElement>('tbody a')).map((link) =>
        link.getAttribute('href'),
      );
    }

    it('offers to expand only a row the server says what it affects for', async () => {
      await opened(expandable());

      expect([!!disclosure('CVE-2025-9902'), !!disclosure('CVE-2026-1234')]).toEqual([true, false]);
    });

    it('says whether the row is expanded', async () => {
      const fixture = await opened(expandable());
      const before = disclosure('CVE-2025-9902')?.getAttribute('aria-expanded');

      disclosure('CVE-2025-9902')?.click();
      fixture.detectChanges();
      server.expectOne(AFFECTED.href).flush(affected([]), OK);

      expect([before, disclosure('CVE-2025-9902')?.getAttribute('aria-expanded')]).toEqual([
        'false',
        'true',
      ]);
    });

    it('lists the artefacts it affects in the order the server sends, each linking to its page', async () => {
      await expanded();

      expect(artefactLinks()).toEqual([
        `/supply/artefacts/${RELEASED_DIGEST}`,
        `/supply/artefacts/${HELD_DIGEST}`,
      ]);
    });

    it('says where each artefact is held and whether it is released, in words', async () => {
      const fixture = await expanded();

      expect([
        text(fixture).includes('Released, in released/app, mirror/app'),
        text(fixture).includes('Held, in team/app'),
      ]).toEqual([true, true]);
    });

    it('reads more affected artefacts through the link the answer offers', async () => {
      const fixture = await expanded(
        affected([held(RELEASED_DIGEST, true, ['released/app'])], MORE_AFFECTED),
      );

      button('Show more affected')?.click();
      server
        .expectOne(MORE_AFFECTED.href)
        .flush(affected([held(HELD_DIGEST, false, ['team/app'])]), OK);
      await settled(fixture);

      expect(artefactLinks()).toEqual([
        `/supply/artefacts/${RELEASED_DIGEST}`,
        `/supply/artefacts/${HELD_DIGEST}`,
      ]);
    });

    it('shows that it is reading inside the row until the answer comes', async () => {
      const fixture = await opened(expandable());

      disclosure('CVE-2025-9902')?.click();
      fixture.detectChanges();
      const isReading = !!document.querySelector('tbody [aria-busy="true"]');
      server.expectOne(AFFECTED.href).flush(affected([]), OK);

      expect(isReading).toBe(true);
    });

    it('says inside the row when what it affects cannot be read', async () => {
      const fixture = await opened(expandable());

      disclosure('CVE-2025-9902')?.click();
      fixture.detectChanges();
      server
        .expectOne(AFFECTED.href)
        .flush(null, { status: 503, statusText: 'Service Unavailable' });
      await settled(fixture);

      expect(document.querySelector('tbody [role="alert"]')?.textContent).toContain(
        'What it affects cannot be read for now. Try again in a moment.',
      );
    });

    it('folds the row away again', async () => {
      const fixture = await expanded();

      disclosure('CVE-2025-9902')?.click();
      fixture.detectChanges();

      expect([disclosure('CVE-2025-9902')?.getAttribute('aria-expanded'), artefactLinks()]).toEqual(
        ['false', []],
      );
    });
  });
});
