import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ApiHome } from '@core/api-home/api-home';
import { StorageAndCache } from './storage-and-cache';

const CACHE_SIGNALS = { method: 'GET', href: '/api/cache-signals' };

const SIGNALLED = { hours: 24, hits: 120, evictions: 7, bypasses: 2 };

describe('StorageAndCache', () => {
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

  async function settled(fixture: ComponentFixture<StorageAndCache>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  async function opened(answer: object = SIGNALLED, status = 200) {
    await served({ cacheSignals: CACHE_SIGNALS });
    const fixture = TestBed.createComponent(StorageAndCache);
    fixture.detectChanges();
    server
      .expectOne(CACHE_SIGNALS.href)
      .flush(answer, { status, statusText: status === 200 ? 'OK' : 'Forbidden' });
    await settled(fixture);
    return fixture;
  }

  function signal(fixture: ComponentFixture<StorageAndCache>, term: string) {
    const terms = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('dt'));
    return terms
      .find((candidate) => candidate.textContent?.trim() === term)
      ?.nextElementSibling?.textContent?.trim();
  }

  function text(fixture: ComponentFixture<StorageAndCache>) {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  it('reads what the read cache did through the link the home offers', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('Over the last 24 hours, across every replica');
  });

  it('states the hits, evictions and bypasses in words', async () => {
    const fixture = await opened();

    expect([
      signal(fixture, 'Hits'),
      signal(fixture, 'Evictions'),
      signal(fixture, 'Bypasses'),
    ]).toEqual([
      '120 reads served from the cache',
      '7 entries evicted to admit others',
      '2 reads served around a cache error',
    ]);
  });

  it('says how full the cache is is not a signal, and shows none', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain(
      'How full the cache is is not shown: a full cache is a healthy one.',
    );
  });

  it('shows the server refusing to say what the read cache did', async () => {
    const fixture = await opened(
      {
        type: 'urn:vauban:problem:not-install-administrator',
        detail: 'Only an install administrator may do this.',
        status: 403,
      },
      403,
    );

    expect(text(fixture)).toContain('Only an install administrator may do this.');
  });

  it('says so when the home offers nothing to read', async () => {
    await served({});
    const fixture = TestBed.createComponent(StorageAndCache);
    fixture.detectChanges();
    await settled(fixture);

    expect(text(fixture)).toContain('This install offers no storage or cache signals to read.');
  });

  it('says storage and cache cannot be read for now when the home cannot be read', async () => {
    await served({});
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(StorageAndCache);
    fixture.detectChanges();
    await settled(fixture);

    expect([
      document.querySelector('[role="alert"]')?.textContent?.trim(),
      ((fixture.nativeElement as HTMLElement).textContent ?? '').includes(
        'This install offers no storage or cache signals to read.',
      ),
    ]).toEqual(['This is unavailable for now. Try again in a moment.', false]);
  });
});
