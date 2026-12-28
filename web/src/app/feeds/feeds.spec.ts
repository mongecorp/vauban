import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ApiHome } from '@core/api-home/api-home';
import { Feeds } from './feeds';

const ADVISORY_FEEDS = { method: 'GET', href: '/api/advisory-feeds' };
const OUTBOUND = { method: 'GET', href: '/api/outbound-destinations' };

const SYNCED = {
  advisorySet: { version: 7, committedAt: '2026-12-07T12:00:00Z' },
  feeds: [
    { name: 'Debian', lastRefreshedAt: '2026-12-07T11:30:00Z' },
    { name: 'npm', lastRefreshedAt: '2026-12-07T11:45:00Z' },
  ],
};

const CONNECTING = {
  settings: [
    { setting: 'DATABASE_URL', destinations: ['db.internal:5432'] },
    { setting: 'VAUBAN_S3_ENDPOINT', destinations: [] },
  ],
};

const FORBIDDEN = { status: 403, statusText: 'Forbidden' };

describe('Feeds', () => {
  let server: HttpTestingController;

  async function served(affordances: object) {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances });
    await loading;
  }

  afterEach(() => server.verify());

  async function settled(fixture: ComponentFixture<Feeds>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  async function opened(feeds: object = SYNCED, outbound: object = CONNECTING) {
    const fixture = TestBed.createComponent(Feeds);
    fixture.detectChanges();
    server.expectOne(ADVISORY_FEEDS.href).flush(feeds);
    server.expectOne(OUTBOUND.href).flush(outbound);
    await settled(fixture);
    return fixture;
  }

  function rows(fixture: ComponentFixture<Feeds>, table: string) {
    const element = fixture.nativeElement as HTMLElement;
    return Array.from(element.querySelectorAll(`table[aria-label="${table}"] tbody tr`)).map(
      (row) => Array.from(row.querySelectorAll('td, th'), (cell) => cell.textContent?.trim()),
    );
  }

  function text(fixture: ComponentFixture<Feeds>) {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  it('names each feed with when its advisories are from, in UTC', async () => {
    await served({ advisoryFeeds: ADVISORY_FEEDS, outboundDestinations: OUTBOUND });

    const fixture = await opened();

    expect(rows(fixture, 'Advisory feeds')).toEqual([
      ['Debian', '2026-12-07 11:30 UTC'],
      ['npm', '2026-12-07 11:45 UTC'],
    ]);
  });

  it('names the advisory set verdicts stand on', async () => {
    await served({ advisoryFeeds: ADVISORY_FEEDS, outboundDestinations: OUTBOUND });

    const fixture = await opened();

    expect(text(fixture)).toContain('Advisory set 7, committed 2026-12-07 12:00 UTC');
  });

  it('lays both tables out in the table look every list shares', async () => {
    await served({ advisoryFeeds: ADVISORY_FEEDS, outboundDestinations: OUTBOUND });

    const fixture = await opened();

    const element = fixture.nativeElement as HTMLElement;
    expect(Array.from(element.querySelectorAll('thead'), (head) => head.className)).toEqual(
      Array(2).fill(expect.stringContaining('text-muted-foreground')),
    );
    expect(Array.from(element.querySelectorAll('th'), (cell) => cell.className)).toEqual(
      Array(4).fill(expect.stringContaining('column-title')),
    );
  });

  it('sets an outbound setting that is not set in muted text', async () => {
    await served({ advisoryFeeds: ADVISORY_FEEDS, outboundDestinations: OUTBOUND });

    const fixture = await opened();

    const unset = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('td')).find(
      (cell) => cell.textContent?.trim() === 'Not set',
    );
    expect(unset?.classList).toContain('text-muted-foreground');
  });

  it('says no feed keeps the advisories up to date when none is synced', async () => {
    await served({ advisoryFeeds: ADVISORY_FEEDS, outboundDestinations: OUTBOUND });

    const fixture = await opened({ advisorySet: { version: 0 }, feeds: [] });

    expect(text(fixture)).toContain('No feed keeps the advisories up to date.');
  });

  it('names every outbound setting and where it leads, or that it is not set', async () => {
    await served({ advisoryFeeds: ADVISORY_FEEDS, outboundDestinations: OUTBOUND });

    const fixture = await opened();

    expect(rows(fixture, 'Outbound destinations')).toEqual([
      ['DATABASE_URL', 'db.internal:5432'],
      ['VAUBAN_S3_ENDPOINT', 'Not set'],
    ]);
  });

  it('shows the server refusing a read, in place', async () => {
    await served({ advisoryFeeds: ADVISORY_FEEDS, outboundDestinations: OUTBOUND });
    const fixture = TestBed.createComponent(Feeds);
    fixture.detectChanges();
    server.expectOne(ADVISORY_FEEDS.href).flush(
      {
        type: 'urn:vauban:problem:not-install-administrator',
        detail: 'Only an install administrator may do this.',
        status: 403,
      },
      FORBIDDEN,
    );
    server.expectOne(OUTBOUND.href).flush(CONNECTING);
    await settled(fixture);

    expect(text(fixture)).toContain('Only an install administrator may do this.');
  });

  it('says this install offers neither when the home leads to none', async () => {
    await served({});

    const fixture = TestBed.createComponent(Feeds);
    fixture.detectChanges();
    await settled(fixture);

    expect(text(fixture)).toContain('This install offers no feeds or destinations to read.');
  });

  it('says the feeds cannot be read for now when the home cannot be read', async () => {
    await served({});
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(Feeds);
    fixture.detectChanges();
    await settled(fixture);

    expect([
      document.querySelector('[role="alert"]')?.textContent?.trim(),
      ((fixture.nativeElement as HTMLElement).textContent ?? '').includes(
        'This install offers no feeds or destinations to read.',
      ),
    ]).toEqual(['This is unavailable for now. Try again in a moment.', false]);
  });
});
