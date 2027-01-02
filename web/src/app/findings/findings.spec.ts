import { provideHttpClient } from '@angular/common/http';
import {
  HttpTestingController,
  provideHttpClientTesting,
  TestRequest,
} from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Findings } from './findings';
import { pressWhileBusy } from '@shared/sending.testing';

const FINDINGS = { method: 'GET', href: '/api/findings' };
const OVERVIEW = { method: 'GET', href: '/api/overview' };
const TOTAL = { method: 'GET', href: '/api/findings/total' };
const NEXT = { method: 'GET', href: '/api/findings?after=eyJh' };
const OK = { status: 200, statusText: 'OK' };
const REFRESHED = '2026-12-16T00:46:12Z';

function advisory(id: string, overrides: object = {}) {
  return {
    advisory: id,
    feed: 'osv',
    isFeedSynced: true,
    severity: 'HIGH',
    isFixAvailable: true,
    affectedHoldings: 892,
    released: 34,
    waived: 1,
    firstFoundIn: 12,
    links: {},
    ...overrides,
  };
}

function page(overrides: object = {}) {
  return {
    advisorySet: 42,
    refreshedAt: REFRESHED,
    advisories: [advisory('CVE-2025-9902'), advisory('CVE-2026-1234')],
    severities: ['CRITICAL', 'HIGH'],
    total: TOTAL,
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

  afterEach(() => {
    server.match((request) => request.url.startsWith(TOTAL.href));
    server.verify();
  });

  async function settled(fixture: ComponentFixture<Findings>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  /** The reads of a total not answered yet. */
  let totals: TestRequest[];

  /** The screen with its first page read, and its total too unless `total` is null. */
  async function opened(
    answer: object = page(),
    overview: object = healthy(),
    total: object | null = { advisories: 2, holdings: 1784 },
  ) {
    const fixture = TestBed.createComponent(Findings);
    fixture.detectChanges();
    server.expectOne(FINDINGS.href).flush(answer, OK);
    server.expectOne(OVERVIEW.href).flush(overview, OK);
    await settled(fixture);
    totals = server.match(TOTAL.href);
    if (total) {
      totals.pop()?.flush(total, OK);
      await settled(fixture);
    }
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

  /** The advisories listed, by id. */
  function listed() {
    return Array.from(document.querySelectorAll('tbody th .font-medium'), (id) => id.textContent);
  }

  function button(name: string) {
    return Array.from(document.querySelectorAll<HTMLButtonElement>('button')).find(
      (each) => each.textContent?.trim() === name,
    );
  }

  it('lists one row per advisory, in the order the server sends', async () => {
    await opened();

    expect(listed()).toEqual(['CVE-2025-9902', 'CVE-2026-1234']);
  });

  it('marks an advisory new in the set the page is as of, and says in which set an earlier one was found', async () => {
    await opened(
      page({
        advisories: [
          advisory('CVE-NEW', { firstFoundIn: 42 }),
          advisory('CVE-KNOWN', { firstFoundIn: 12 }),
        ],
      }),
    );

    expect(rows().map((row) => row[0])).toEqual([
      'CVE-NEW osv New in advisory set 42',
      'CVE-KNOWN osv · First found in advisory set 12',
    ]);
  });

  it('says the first set is not recorded for an advisory found before Vauban kept it', async () => {
    await opened(page({ advisories: [advisory('CVE-OLD', { firstFoundIn: undefined })] }));

    expect(rows()[0][0]).toBe('CVE-OLD osv · First found in an advisory set not recorded');
  });

  it('says severity, the counts and whether a fix is published in words', async () => {
    await opened();

    expect(rows()[0]).toEqual([
      'CVE-2025-9902 osv · First found in advisory set 12',
      'High',
      '892',
      '34',
      'Published',
      '1 waived of 34 released',
    ]);
  });

  it('heads the column of severity and score as holding both', async () => {
    await opened();

    expect(
      Array.from(document.querySelectorAll('thead th'), (header) => header.textContent?.trim()),
    ).toContain('Severity and score');
  });

  it('says a severity the feed does not state is not stated, and a fix none published', async () => {
    await opened(
      page({ advisories: [advisory('GHSA-4xq2', { severity: null, isFixAvailable: false })] }),
    );

    expect([rows()[0][1], rows()[0][4]]).toEqual(['No severity stated', 'None published']);
  });

  it('says of an advisory known from a feed no longer synced that nothing updates it', async () => {
    await opened(
      page({
        advisories: [advisory('DEBIAN-CVE-2026-1', { feed: 'Debian', isFeedSynced: false })],
      }),
    );

    expect(rows()[0][0]).toContain(
      'Known from Debian, a feed no longer synced: it still counts in the verdict, and nothing updates it.',
    );
  });

  it('says the CVSS base score an advisory states beside its severity', async () => {
    await opened(
      page({ advisories: [advisory('CVE-2026-1234', { score: 7.5, isScoreStated: true })] }),
    );

    expect(rows()[0][1]).toBe('High CVSS base score 7.5');
  });

  it('says an advisory that states no CVSS base score states none', async () => {
    await opened(
      page({ advisories: [advisory('GHSA-4xq2', { score: null, isScoreStated: false })] }),
    );

    expect(rows()[0][1]).toBe('High No CVSS base score stated');
  });

  it('says in UTC when every feed is from at the earliest, whatever offset the instant is sent at', async () => {
    const fixture = await opened(page({ refreshedAt: '2026-12-16T02:46:00+02:00' }));

    expect(text(fixture)).toContain('every feed as of 2026-12-16 00:46 UTC or later');
  });

  it('says which advisory set it is as of, and when every feed is from at the earliest', async () => {
    const fixture = await opened();

    expect([
      text(fixture).includes(
        'As of advisory set 42 · every feed as of 2026-12-16 00:46 UTC or later',
      ),
      document.querySelector('a[href="/advisories/42"]')?.textContent?.trim(),
    ]).toEqual([true, 'advisory set 42']);
  });

  it('says no feed keeps the advisories up to date when none is synced', async () => {
    const fixture = await opened(page({ refreshedAt: null }));

    expect(text(fixture)).toContain(
      'As of advisory set 42 · no feed keeps the advisories up to date',
    );
  });

  it('names the advisory set when nothing is found', async () => {
    const fixture = await opened(page({ advisories: [] }));

    expect(text(fixture)).toContain(
      'No findings across the repositories you can read, as of advisory set 42.',
    );
  });

  it('leads to the advisory set when nothing is found', async () => {
    await opened(page({ advisories: [] }));

    expect(
      Array.from(document.querySelectorAll('section > p a')).map((link) => [
        link.textContent?.trim(),
        link.getAttribute('href'),
      ]),
    ).toEqual([['advisory set 42', '/advisories/42']]);
  });

  it('lets a keyboard scroll the table where the page is narrower', async () => {
    await opened();

    const region = document.querySelector('table')?.closest<HTMLElement>('[role="region"]');
    const label = document.getElementById(region?.getAttribute('aria-labelledby') ?? '');
    expect([region?.tabIndex, label?.textContent]).toEqual([0, 'Findings']);
  });

  it('reads the next page through the link the page offers, below the rows shown', async () => {
    const fixture = await opened(page({ next: NEXT }));

    button('Show more')?.click();
    server.expectOne(NEXT.href).flush(page({ advisories: [advisory('GHSA-0003')] }), OK);
    await settled(fixture);

    expect(listed()).toEqual(['CVE-2025-9902', 'CVE-2026-1234', 'GHSA-0003']);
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

    expect([listed(), text(fixture).includes('As of advisory set 43')]).toEqual([
      ['GHSA-0003'],
      true,
    ]);
  });

  it('reads from the start once while it waits, and says so on its button', async () => {
    const fixture = await opened(page({ next: NEXT }));
    button('Show more')?.click();
    server.expectOne(NEXT.href).flush(page({ advisorySet: 43 }), OK);
    await settled(fixture);
    const fromTheStart = 'Read from the start, as of advisory set 43';

    button(fromTheStart)?.click();
    await settled(fixture);
    pressWhileBusy(button(fromTheStart));
    server.expectOne(FINDINGS.href).flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect(button(fromTheStart)?.hasAttribute('aria-busy')).toBe(false);
  });

  it('reads the next page once, however often it is asked while reading', async () => {
    const fixture = await opened(page({ next: NEXT }));

    button('Show more')?.click();
    button('Show more')?.click();

    const asked = server.match(NEXT.href);
    asked[0].flush(page({ advisories: [advisory('GHSA-0003')] }), OK);
    await settled(fixture);
    expect(asked.length).toBe(1);
  });

  it('reads the next page once while it waits, and says so on its button', async () => {
    const fixture = await opened(page({ next: NEXT }));

    button('Show more')!.click();
    await settled(fixture);
    pressWhileBusy(button('Show more'));
    server.expectOne(NEXT.href).flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);
  });

  it('keeps the advisories shown when the next page cannot be read', async () => {
    const fixture = await opened(page({ next: NEXT }));

    button('Show more')?.click();
    server.expectOne(NEXT.href).flush(null, { status: 503, statusText: 'Service Unavailable' });
    await settled(fixture);

    expect([
      rows().length,
      document.querySelector('[role="alert"]')?.textContent?.trim(),
      !!button('Show more'),
    ]).toEqual([2, 'The findings cannot be read for now. Try again in a moment.', true]);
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
        placements: repositories.map((repository) => ({ repository, mediaType: '', tags: [] })),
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
        `/artefacts/${RELEASED_DIGEST}`,
        `/artefacts/${HELD_DIGEST}`,
      ]);
    });

    it('says where each artefact is held and whether it is released, in words', async () => {
      const fixture = await expanded();

      expect([
        text(fixture).includes('Released, in released/app, mirror/app'),
        text(fixture).includes('Held, in team/app'),
      ]).toEqual([true, true]);
    });

    it('says once a repository that holds an artefact as two versions', async () => {
      const fixture = await expanded(
        affected([held(HELD_DIGEST, false, ['maven/team', 'maven/team'])]),
      );

      expect(text(fixture)).toMatch(/Held, in maven\/team(?!,)/);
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
        `/artefacts/${RELEASED_DIGEST}`,
        `/artefacts/${HELD_DIGEST}`,
      ]);
    });

    it('reads more affected artefacts once, however often it is asked while reading', async () => {
      const fixture = await expanded(
        affected([held(RELEASED_DIGEST, true, ['released/app'])], MORE_AFFECTED),
      );

      button('Show more affected')?.click();
      button('Show more affected')?.click();

      const asked = server.match(MORE_AFFECTED.href);
      asked[0].flush(affected([]), OK);
      await settled(fixture);
      expect(asked.length).toBe(1);
    });

    it('keeps the artefacts shown when more of them cannot be read', async () => {
      const fixture = await expanded(
        affected([held(RELEASED_DIGEST, true, ['released/app'])], MORE_AFFECTED),
      );

      button('Show more affected')?.click();
      server
        .expectOne(MORE_AFFECTED.href)
        .flush(null, { status: 503, statusText: 'Service Unavailable' });
      await settled(fixture);

      expect([
        artefactLinks(),
        document.querySelector('tbody [role="alert"]')?.textContent?.trim(),
        !!button('Show more affected'),
      ]).toEqual([
        [`/artefacts/${RELEASED_DIGEST}`],
        'What it affects cannot be read for now. Try again in a moment.',
        true,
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

  function field<Control extends HTMLElement>(label: string) {
    const named = Array.from(document.querySelectorAll('label')).find(
      (each) => each.textContent?.trim() === label,
    );
    return document.getElementById(named?.getAttribute('for') ?? '') as Control;
  }

  function choose(label: string, value: string) {
    const select = field<HTMLSelectElement>(label);
    select.value = value;
    select.dispatchEvent(new Event('input'));
    select.dispatchEvent(new Event('change'));
  }

  async function filteredBy(fixture: ComponentFixture<Findings>, choices: () => void) {
    choices();
    fixture.detectChanges();
    button('Filter')?.click();
    await settled(fixture);
  }

  function filteredRead() {
    return server.expectOne(
      (request) => request.url === FINDINGS.href && request.params.has('severity'),
    );
  }

  it('offers the severities the server names, in words', async () => {
    await opened();

    expect(
      Array.from(field<HTMLSelectElement>('Severity').options).map((option) => option.text.trim()),
    ).toEqual(['Any', 'Critical', 'High']);
  });

  it('reads the register through every filter chosen', async () => {
    const fixture = await opened();

    await filteredBy(fixture, () => {
      choose('Severity', 'HIGH');
      choose('Fix', 'none');
      field<HTMLInputElement>('Released only').click();
    });

    const asked = filteredRead();
    asked.flush(page(), OK);
    expect(asked.request.params.toString()).toBe(
      'severity=HIGH&fixAvailable=false&releasedOnly=true',
    );
  });

  it('says that every advisory is shown while no filter is in force', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('Showing every advisory found, the most released first.');
  });

  it('says every filter in force', async () => {
    const fixture = await opened();

    await filteredBy(fixture, () => {
      choose('Severity', 'HIGH');
      choose('Fix', 'published');
      field<HTMLInputElement>('Released only').click();
    });
    filteredRead().flush(page(), OK);
    await settled(fixture);

    expect(text(fixture)).toContain(
      'Showing advisories of high severity, with a fix published, released, the most released first.',
    );
  });

  it('says a severity Vauban has no word for as its feed states it', async () => {
    const fixture = await opened(page({ severities: ['Unimportant'] }));

    await filteredBy(fixture, () => choose('Severity', 'Unimportant'));
    filteredRead().flush(page({ advisories: [], severities: ['Unimportant'] }), OK);
    await settled(fixture);

    expect([
      text(fixture).includes('Showing advisories of Unimportant severity,'),
      !!button('Clear Unimportant severity'),
    ]).toEqual([true, true]);
  });

  it('offers to clear each filter alone when no advisory matches', async () => {
    const fixture = await opened();

    await filteredBy(fixture, () => {
      choose('Severity', 'CRITICAL');
      choose('Fix', 'none');
      field<HTMLInputElement>('Released only').click();
    });
    filteredRead().flush(page({ advisories: [] }), OK);
    await settled(fixture);

    expect([
      text(fixture).includes('No advisory matches these filters.'),
      !!button('Clear critical severity'),
      !!button('Clear none published'),
      !!button('Clear released'),
    ]).toEqual([true, true, true, true]);
  });

  it('keeps the other filters when one is cleared', async () => {
    const fixture = await opened();
    await filteredBy(fixture, () => {
      choose('Severity', 'CRITICAL');
      choose('Fix', 'none');
    });
    filteredRead().flush(page({ advisories: [] }), OK);
    await settled(fixture);

    button('Clear none published')?.click();
    await settled(fixture);

    const asked = filteredRead();
    asked.flush(page({ advisories: [] }), OK);
    expect(asked.request.params.toString()).toBe('severity=CRITICAL');
  });

  it('drops a page read for filters no longer in force', async () => {
    const fixture = await opened();
    await filteredBy(fixture, () => choose('Severity', 'CRITICAL'));
    const earlier = filteredRead();
    await filteredBy(fixture, () => choose('Severity', 'HIGH'));
    filteredRead().flush(page({ advisories: [advisory('CVE-HIGH')] }), OK);
    await settled(fixture);

    earlier.flush(page({ advisories: [advisory('CVE-CRITICAL')] }), OK);
    await settled(fixture);

    expect(listed()).toEqual(['CVE-HIGH']);
  });

  it('reads the next page of the filters in force while one of the earlier filters is read', async () => {
    const filteredNext = { method: 'GET', href: '/api/findings?severity=HIGH&after=2' };
    const fixture = await opened(page({ next: NEXT }));
    button('Show more')?.click();
    const earlier = server.expectOne(NEXT.href);
    await filteredBy(fixture, () => choose('Severity', 'HIGH'));
    filteredRead().flush(page({ next: filteredNext }), OK);
    await settled(fixture);

    button('Show more')?.click();

    const asked = server.match(filteredNext.href);
    [earlier, ...asked].forEach((read) => read.flush(page(), OK));
    expect(asked.length).toBe(1);
  });

  it('counts the advisories and the holdings they affect across every page', async () => {
    const fixture = await opened(page(), healthy(), { advisories: 128, holdings: 904 });

    expect(text(fixture)).toContain('128 advisories · 904 holdings affected');
  });

  it('counts one advisory and one holding in the singular', async () => {
    const fixture = await opened(page(), healthy(), { advisories: 1, holdings: 1 });

    expect(text(fixture)).toContain('1 advisory · 1 holding affected');
  });

  it('lists the advisories while their total is still being counted', async () => {
    const fixture = await opened(page(), healthy(), null);

    expect([rows().length, text(fixture).includes('Counting')]).toEqual([2, true]);
  });

  it('announces the total alone, once it is counted', async () => {
    const fixture = await opened(page(), healthy(), null);
    const announced = document.querySelector('vb-findings-total [role="status"]');
    const whileCounting = announced?.textContent?.trim();

    totals.pop()?.flush({ advisories: 128, holdings: 904 }, OK);
    await settled(fixture);

    expect([
      whileCounting,
      announced?.isConnected,
      announced?.textContent?.replace(/\s+/g, ' ').trim(),
    ]).toEqual(['', true, '128 advisories · 904 holdings affected']);
  });

  it('says the total cannot be counted, and keeps the list, when its read fails', async () => {
    const fixture = await opened(page(), healthy(), null);

    totals.pop()?.flush(null, { status: 503, statusText: 'Service Unavailable' });
    await settled(fixture);

    expect([rows().length, text(fixture).includes('The total cannot be counted for now.')]).toEqual(
      [2, true],
    );
  });

  it('drops a total counted for filters no longer in force', async () => {
    const fixture = await opened(page(), healthy(), null);
    const earlier = totals.pop();
    await filteredBy(fixture, () => choose('Severity', 'HIGH'));
    filteredRead().flush(
      page({ total: { method: 'GET', href: '/api/findings/total?severity=HIGH' } }),
      OK,
    );
    await settled(fixture);
    server.expectOne('/api/findings/total?severity=HIGH').flush({ advisories: 3, holdings: 7 }, OK);

    earlier?.flush({ advisories: 128, holdings: 904 }, OK);
    await settled(fixture);

    expect(text(fixture)).toContain('3 advisories · 7 holdings affected');
  });
});
