import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { ApiHome } from '@core/api-home/api-home';
import { landsOnGetStartedWhileIncomplete } from './lands-on-get-started.guard';

@Component({ template: '' })
class Screen {}

/** How many times the overview was shown. */
let overviewsShown = 0;

@Component({ template: '' })
class Overview {
  constructor() {
    overviewsShown += 1;
  }
}

const FRAME = { method: 'GET', href: '/api/frame' };
const INCOMPLETE = { mode: 'standalone', advisorySet: 1, gettingStarted: { done: 3, of: 5 } };
const COMPLETE = { mode: 'standalone', advisorySet: 1 };

describe('landsOnGetStartedWhileIncomplete', () => {
  let server: HttpTestingController;
  let router: Router;
  let harness: RouterTestingHarness;

  async function served(affordances: object) {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([
          { path: 'login', component: Screen },
          {
            path: 'supply',
            children: [
              { path: 'start', component: Screen },
              { path: 'findings', component: Screen },
              {
                path: '',
                pathMatch: 'full',
                canActivate: [landsOnGetStartedWhileIncomplete],
                component: Overview,
              },
            ],
          },
        ]),
        provideHttpClient(),
        provideHttpClientTesting(),
      ],
    });
    server = TestBed.inject(HttpTestingController);
    router = TestBed.inject(Router);
    harness = await RouterTestingHarness.create();
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances });
    await loading;
    overviewsShown = 0;
  }

  async function landed(url: string, frame: object | undefined) {
    const landing = harness.navigateByUrl(url);
    if (frame) {
      await new Promise((answered) => setTimeout(answered));
      server.expectOne(FRAME.href).flush(frame);
    }
    await landing;
  }

  afterEach(() => {
    vi.useRealTimers();
    server.verify();
  });

  it('lands on Get started, never showing the overview, while Get started is incomplete', async () => {
    await served({ frame: FRAME });
    await harness.navigateByUrl('/login');

    await landed('/supply', INCOMPLETE);

    expect(router.url).toBe('/supply/start');
    expect(overviewsShown).toBe(0);
  });

  it('lands on the overview once Get started is complete', async () => {
    await served({ frame: FRAME });

    await landed('/supply', COMPLETE);

    expect(router.url).toBe('/supply');
    expect(overviewsShown).toBe(1);
  });

  it('shows the overview to a person already in the frame, whatever Get started holds', async () => {
    await served({ frame: FRAME });
    await landed('/supply/findings', undefined);

    await landed('/supply', undefined);

    expect(router.url).toBe('/supply');
  });

  it('shows the overview when the frame cannot be read', async () => {
    await served({ frame: FRAME });

    const landing = harness.navigateByUrl('/supply');
    await new Promise((answered) => setTimeout(answered));
    server.expectOne(FRAME.href).flush(null, { status: 503, statusText: 'Unavailable' });
    await landing;

    expect(router.url).toBe('/supply');
  });

  it('shows the overview when the frame does not answer in time', async () => {
    await served({ frame: FRAME });
    vi.useFakeTimers();

    const landing = harness.navigateByUrl('/supply');
    await vi.advanceTimersByTimeAsync(0);
    const unanswered = server.expectOne(FRAME.href);
    await vi.advanceTimersByTimeAsync(5_000);
    await landing;

    expect(unanswered.cancelled).toBe(true);
    expect(router.url).toBe('/supply');
  });

  it('shows the overview when the home offers no frame', async () => {
    await served({});

    await landed('/supply', undefined);

    expect(router.url).toBe('/supply');
  });
});
