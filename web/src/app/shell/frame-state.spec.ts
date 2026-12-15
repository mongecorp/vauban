import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { DOCUMENT } from '@angular/core';
import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { FrameState } from './frame-state';

@Component({ template: '' })
class Screen {}

const FRAME = { method: 'GET', href: '/api/frame' };

const NEEDING_ATTENTION = {
  mode: 'standalone',
  advisorySet: 42,
  gettingStarted: { done: 3, of: 5 },
  findings: 12,
  expiringWaivers: 3,
};

describe('FrameState', () => {
  let server: HttpTestingController;
  let frame: FrameState;

  async function served(affordances: object) {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([{ path: '**', component: Screen }]),
        provideHttpClient(),
        provideHttpClientTesting(),
        FrameState,
      ],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances });
    await loading;
    frame = TestBed.inject(FrameState);
  }

  async function answered(view: object = NEEDING_ATTENTION) {
    server.expectOne(FRAME.href).flush(view);
    await vi.advanceTimersByTimeAsync(0);
  }

  function shown(visibility: DocumentVisibilityState) {
    const document = TestBed.inject(DOCUMENT);
    Object.defineProperty(document, 'visibilityState', { value: visibility, configurable: true });
    document.dispatchEvent(new Event('visibilitychange'));
  }

  beforeEach(() => vi.useFakeTimers());

  afterEach(() => {
    frame?.stop();
    shown('visible');
    server.verify();
    vi.useRealTimers();
  });

  it('reads the frame the home offers', async () => {
    await served({ frame: FRAME });

    frame.start();
    await answered();

    expect(frame.view()).toEqual(NEEDING_ATTENTION);
  });

  it('reads it again every 30 seconds while the page is visible', async () => {
    await served({ frame: FRAME });
    frame.start();
    await answered();

    await vi.advanceTimersByTimeAsync(30_000);
    await answered({ ...NEEDING_ATTENTION, findings: 13 });

    expect(frame.view()?.findings).toBe(13);
  });

  it('stops reading while the page is hidden', async () => {
    await served({ frame: FRAME });
    frame.start();
    await answered();

    shown('hidden');
    await vi.advanceTimersByTimeAsync(90_000);

    server.expectNone(FRAME.href);
  });

  it('reads at once when the page is shown again', async () => {
    await served({ frame: FRAME });
    frame.start();
    await answered();
    shown('hidden');

    shown('visible');
    await answered({ ...NEEDING_ATTENTION, expiringWaivers: 4 });

    expect(frame.view()?.expiringWaivers).toBe(4);
  });

  it('keeps what it last read when a read fails', async () => {
    await served({ frame: FRAME });
    frame.start();
    await answered();

    await vi.advanceTimersByTimeAsync(30_000);
    server.expectOne(FRAME.href).flush(null, { status: 503, statusText: 'Unavailable' });
    await vi.advanceTimersByTimeAsync(0);

    expect(frame.view()).toEqual(NEEDING_ATTENTION);
  });

  it('reads nothing when the home offers no frame', async () => {
    await served({});

    frame.start();
    await vi.advanceTimersByTimeAsync(30_000);

    server.expectNone(FRAME.href);
    expect(frame.view()).toBeUndefined();
  });

  async function landedOn(url: string) {
    await TestBed.inject(Router).navigateByUrl(url);
  }

  it('takes a landing on the overview to Get started while it is incomplete', async () => {
    await served({ frame: FRAME });
    await landedOn('/supply');

    frame.start();
    await answered();

    expect(TestBed.inject(Router).url).toBe('/supply/start');
  });

  it('leaves the overview alone once Get started is complete', async () => {
    await served({ frame: FRAME });
    await landedOn('/supply');

    frame.start();
    await answered({ ...NEEDING_ATTENTION, gettingStarted: undefined });

    expect(TestBed.inject(Router).url).toBe('/supply');
  });

  it('leaves any other screen alone', async () => {
    await served({ frame: FRAME });
    await landedOn('/supply/findings');

    frame.start();
    await answered();

    expect(TestBed.inject(Router).url).toBe('/supply/findings');
  });

  it('takes only the landing to Get started, not a later return to the overview', async () => {
    await served({ frame: FRAME });
    await landedOn('/supply/findings');
    frame.start();
    await answered();

    await landedOn('/supply');
    await vi.advanceTimersByTimeAsync(30_000);
    await answered();

    expect(TestBed.inject(Router).url).toBe('/supply');
  });

  it('shows the progress Get started read beside it, without reading the frame again', async () => {
    await served({ frame: FRAME });
    frame.start();
    await answered();

    frame.followGettingStarted({ done: 4, of: 5 });

    expect(frame.view()?.gettingStarted).toEqual({ done: 4, of: 5 });
    server.expectNone(FRAME.href);
  });

  it('drops the progress once Get started reads every step done', async () => {
    await served({ frame: FRAME });
    frame.start();
    await answered();

    frame.followGettingStarted({ done: 5, of: 5 });

    expect(frame.view()?.gettingStarted).toBeUndefined();
  });
});
