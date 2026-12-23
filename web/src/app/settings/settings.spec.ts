import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Settings } from './settings';

const GET = (href: string) => ({ method: 'GET', href });

describe('Settings', () => {
  async function opened(affordances: object) {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    const server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances });
    await loading;
    const fixture = TestBed.createComponent(Settings);
    fixture.detectChanges();
    return fixture.nativeElement as HTMLElement;
  }

  function areas(element: HTMLElement) {
    return Array.from(element.querySelectorAll('a')).map((link) => [
      link.textContent?.trim(),
      link.getAttribute('href'),
    ]);
  }

  it('leads to each area the home offers', async () => {
    const element = await opened({
      advisoryFeeds: GET('/api/advisory-feeds'),
      principals: GET('/api/principals'),
    });

    expect(areas(element)).toEqual([
      ['Principals', '/supply/settings/principals'],
      ['Feeds', '/supply/settings/feeds'],
    ]);
  });

  it('leads to an area through any of the links it reads', async () => {
    const element = await opened({ outboundDestinations: GET('/api/outbound-destinations') });

    expect(areas(element)).toEqual([['Feeds', '/supply/settings/feeds']]);
  });

  it('leads to the storage and cache when the home offers what the read cache did', async () => {
    const element = await opened({ cacheSignals: GET('/api/cache-signals') });

    expect(areas(element)).toEqual([['Storage and cache', '/supply/settings/storage']]);
  });

  it('leads to the service accounts when the home offers them', async () => {
    const element = await opened({ serviceAccounts: GET('/api/service-accounts') });

    expect(areas(element)).toEqual([['Service accounts', '/supply/settings/service-accounts']]);
  });

  it('says so when the home offers nothing to set', async () => {
    const element = await opened({});

    expect(element.textContent).toContain('There is nothing here for you to set.');
  });

  it('says the settings cannot be read for now when the home cannot be read', async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    const server = TestBed.inject(HttpTestingController);
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(Settings);
    fixture.detectChanges();

    expect([
      document.querySelector('[role="alert"]')?.textContent?.trim(),
      ((fixture.nativeElement as HTMLElement).textContent ?? '').includes(
        'There is nothing here for you to set.',
      ),
    ]).toEqual(['Settings cannot be read for now. Try again in a moment.', false]);
  });
});
