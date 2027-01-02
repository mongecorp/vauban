import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Advisories } from './advisories';
import { pressWhileBusy } from '@shared/sending.testing';

const ADVISORIES = { method: 'GET', href: '/api/advisories' };
const TOTAL = { method: 'GET', href: '/api/advisories/total' };
const NEXT = { method: 'GET', href: '/api/advisories?after=eyJh' };
const OK = { status: 200, statusText: 'OK' };

function advisory(id: string, overrides: object = {}) {
  return {
    advisory: id,
    feed: 'npm',
    isFeedSynced: true,
    summary: 'A flaw.',
    severity: 'HIGH',
    score: 7.5,
    isScoreStated: true,
    modifiedAt: '2026-12-09T08:15:00Z',
    isWithdrawn: false,
    isNoLongerListed: false,
    affectedHoldings: 0,
    links: { affected: { method: 'GET', href: `/api/advisories/${id}/affected` } },
    ...overrides,
  };
}

function page(overrides: object = {}) {
  return {
    advisorySet: 42,
    refreshedAt: '2026-12-16T00:46:12Z',
    advisories: [advisory('GHSA-0001')],
    feeds: ['Debian', 'npm'],
    total: TOTAL,
    ...overrides,
  };
}

describe('Advisories', () => {
  let server: HttpTestingController;

  async function homeOffering(affordances: object) {
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances });
    await loading;
  }

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    server = TestBed.inject(HttpTestingController);
    await homeOffering({ advisories: ADVISORIES });
  });

  afterEach(() => server.verify());

  async function settled(fixture: ComponentFixture<Advisories>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  function created(filters: { named?: string; feed?: string } = {}) {
    const fixture = TestBed.createComponent(Advisories);
    for (const [name, value] of Object.entries(filters)) {
      fixture.componentRef.setInput(name, value);
    }
    fixture.detectChanges();
    return fixture;
  }

  /** Answers the page read at `address`, then its total. */
  async function answered(
    fixture: ComponentFixture<Advisories>,
    address: string,
    answer: object = page(),
    advisories = 284_512,
  ) {
    server.expectOne((request) => request.urlWithParams === address).flush(answer, OK);
    await settled(fixture);
    server.expectOne(TOTAL.href).flush({ advisories }, OK);
    await settled(fixture);
  }

  async function opened(answer: object = page(), advisories?: number) {
    const fixture = created();
    await answered(fixture, ADVISORIES.href, answer, advisories);
    return fixture;
  }

  function element(fixture: ComponentFixture<Advisories>) {
    return fixture.nativeElement as HTMLElement;
  }

  function text(fixture: ComponentFixture<Advisories>): string {
    return (element(fixture).textContent ?? '').replace(/\s+/g, ' ');
  }

  function button(fixture: ComponentFixture<Advisories>, name: string) {
    return Array.from(element(fixture).querySelectorAll('button')).find(
      (each) => each.textContent?.trim() === name,
    );
  }

  function link(fixture: ComponentFixture<Advisories>, name: string) {
    return Array.from(element(fixture).querySelectorAll('a')).find(
      (each) => each.textContent?.trim() === name,
    );
  }

  it('lists each advisory with its feed, what it states and when it was modified', async () => {
    const fixture = await opened();

    expect(element(fixture).querySelector('tbody tr')?.textContent?.replace(/\s+/g, ' ')).toMatch(
      /GHSA-0001.*npm.*A flaw\..*High.*CVSS base score 7\.5.*2026-12-09/,
    );
  });

  it('counts the advisories across every page', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('284,512 advisories');
  });

  it('leads from each advisory to what it affects', async () => {
    const fixture = await opened();

    expect(link(fixture, 'GHSA-0001')?.getAttribute('href')).toBe('/affected/GHSA-0001');
  });

  it('leads to the advisory set it is as of, and to the findings', async () => {
    const fixture = await opened();

    expect(link(fixture, 'advisory set 42')?.getAttribute('href')).toBe('/advisories/42');
    expect(link(fixture, 'Findings')?.getAttribute('href')).toBe('/findings');
  });

  it.each([
    [0, 'Not found'],
    [1, 'Found in 1 place'],
    [1200, 'Found in 1,200 places'],
  ])('says where what is held is reached: %i', async (affectedHoldings, said) => {
    const fixture = await opened(
      page({ advisories: [advisory('GHSA-0001', { affectedHoldings })] }),
    );

    expect(text(fixture)).toContain(said);
  });

  it.each([
    [{ cve: 'CVE-2026-1234' }, 'CVE-2026-1234'],
    [{ isWithdrawn: true }, 'Withdrawn by its feed'],
    [{ isNoLongerListed: true }, 'No longer listed by its feed'],
    [{ isFeedSynced: false }, 'a feed no longer synced'],
    [{ summary: undefined }, 'No summary stated'],
    [{ severity: undefined }, 'No severity stated'],
  ])('says what a row is, or does not state: %o', async (stated, said) => {
    const fixture = await opened(page({ advisories: [advisory('GHSA-0001', stated)] }));

    expect(text(fixture)).toContain(said);
  });

  it('adds the next page to the rows shown', async () => {
    const fixture = await opened(page({ next: NEXT }));

    button(fixture, 'Show more')?.click();
    server.expectOne(NEXT.href).flush(page({ advisories: [advisory('GHSA-0002')] }), OK);
    await settled(fixture);

    expect(element(fixture).querySelectorAll('tbody tr').length).toBe(2);
    expect(button(fixture, 'Show more')).toBeUndefined();
  });

  it('reads the next page once while it waits, and says so on its button', async () => {
    const fixture = await opened(page({ next: NEXT }));

    button(fixture, 'Show more')!.click();
    await settled(fixture);
    pressWhileBusy(button(fixture, 'Show more'));
    server.expectOne(NEXT.href).flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);
  });

  it('keeps the rows shown when the next page is refused', async () => {
    const fixture = await opened(page({ next: NEXT }));

    button(fixture, 'Show more')?.click();
    server.expectOne(NEXT.href).flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect(element(fixture).querySelectorAll('tbody tr').length).toBe(1);
    expect(text(fixture)).toContain('The advisories cannot be read for now.');
  });

  it('opens narrowed to what the address names, and says so', async () => {
    const fixture = created({ named: 'openssl', feed: 'Debian' });
    await answered(fixture, '/api/advisories?named=openssl&feed=Debian');

    expect(text(fixture)).toContain(
      'Showing the advisories Debian publishes that “openssl” names, the last modified first.',
    );
  });

  it('searches what is typed, and keeps it in the address', async () => {
    const navigated = vi.spyOn(TestBed.inject(Router), 'navigate');
    const fixture = await opened();
    const search = element(fixture).querySelector<HTMLInputElement>('#advisories-named');
    search!.value = ' CVE-2026-1234 ';
    search!.dispatchEvent(new Event('input'));

    button(fixture, 'Filter')?.click();
    await answered(fixture, '/api/advisories?named=CVE-2026-1234');

    expect(navigated.mock.lastCall?.[1]?.queryParams).toEqual({
      named: 'CVE-2026-1234',
      feed: null,
    });
  });

  it('says nothing matches, and reads every advisory once the filter is cleared', async () => {
    const fixture = created({ named: 'opensl' });
    await answered(fixture, '/api/advisories?named=opensl', page({ advisories: [] }), 0);
    expect(text(fixture)).toContain('No advisory matches these filters.');

    button(fixture, 'Clear “opensl”')?.click();
    await answered(fixture, ADVISORIES.href);

    expect(text(fixture)).toContain('GHSA-0001');
  });

  it('says no feed has been synced when no advisory is kept', async () => {
    const fixture = await opened(page({ advisorySet: 0, advisories: [], feeds: [] }), 0);

    expect(text(fixture)).toContain('No advisory yet: no feed has been synced.');
  });

  it('says it cannot be read for now when the server does not answer', async () => {
    const fixture = created();
    server.expectOne(ADVISORIES.href).flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect(text(fixture)).toContain('The advisories cannot be read for now.');
  });

  it('says the total cannot be counted without hiding the advisories', async () => {
    const fixture = created();
    server.expectOne(ADVISORIES.href).flush(page(), OK);
    await settled(fixture);
    server.expectOne(TOTAL.href).flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect(text(fixture)).toContain('The total cannot be counted for now.');
    expect(text(fixture)).toContain('GHSA-0001');
  });

  it('says the advisories are not offered when the home offers none', async () => {
    await homeOffering({});
    const fixture = created();
    await settled(fixture);

    expect(text(fixture)).toContain('The advisories are not offered to you.');
  });
});
