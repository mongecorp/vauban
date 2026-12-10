import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { FrameState } from '../shell/frame-state';
import { Overview } from './overview';

type FrameView = components['schemas']['FrameView'];

const OVERVIEW = { method: 'GET', href: '/api/overview' };

const HEALTHY = {
  feed: { ageSeconds: 840, thresholdSeconds: 86400, isBreaching: false },
  outbox: { ageSeconds: 3, thresholdSeconds: 900, isBreaching: false },
  unevaluatedPulls: { count: 0, threshold: 0, isBreaching: false },
};

const ADMINISTERING = {
  health: HEALTHY,
  sinceYesterday: { ingested: 847, compositionUndetermined: 31, waiversExpiring: 2 },
};

const UNAVAILABLE = { status: 503, statusText: 'Service Unavailable' };

describe('Overview', () => {
  let server: HttpTestingController;

  async function served(affordances: object, frame?: FrameView) {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: FrameState, useValue: { view: signal(frame) } },
      ],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances });
    await loading;
  }

  afterEach(() => server.verify());

  async function opened(answer: object, refusal?: object) {
    const fixture = TestBed.createComponent(Overview);
    fixture.detectChanges();
    server.expectOne(OVERVIEW.href).flush(answer, refusal);
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
    return fixture;
  }

  function signals(fixture: ComponentFixture<Overview>) {
    const element = fixture.nativeElement as HTMLElement;
    return Array.from(element.querySelectorAll('[aria-label="Health"] li'), (item) =>
      (item.textContent ?? '').replace(/\s+/g, ' ').trim(),
    );
  }

  function changes(fixture: ComponentFixture<Overview>) {
    const element = fixture.nativeElement as HTMLElement;
    return Array.from(element.querySelectorAll('[aria-labelledby="since-yesterday"] li'), (item) =>
      Array.from(item.children, (part) => (part.textContent ?? '').trim()).join(' '),
    );
  }

  function link(fixture: ComponentFixture<Overview>, name: string) {
    const element = fixture.nativeElement as HTMLElement;
    return Array.from(element.querySelectorAll('a'))
      .find((anchor) => anchor.textContent?.trim() === name)
      ?.getAttribute('href');
  }

  function text(fixture: ComponentFixture<Overview>) {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  it('states each health signal in words, with its age', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({ health: HEALTHY });

    expect(signals(fixture)).toEqual([
      '✓ Feed 14 min old',
      '✓ Outbox 3 s behind',
      '✓ No pull served without a verdict since yesterday',
    ]);
  });

  it('puts a breaching signal first, naming the threshold it is past', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        outbox: { ageSeconds: 1500, thresholdSeconds: 900, isBreaching: true },
      },
    });

    expect(signals(fixture)).toEqual([
      '⚠ Outbox 25 min behind, past its 15 min threshold',
      '✓ Feed 14 min old',
      '✓ No pull served without a verdict since yesterday',
    ]);
  });

  it('names the pulls served without a verdict since yesterday, past a threshold of none', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        unevaluatedPulls: { count: 3, threshold: 0, isBreaching: true },
      },
    });

    expect(signals(fixture)[0]).toBe(
      '⚠ 3 pulls served without a verdict since yesterday, which enforcement did not judge',
    );
  });

  it('says when no feed has synced yet', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        feed: { ageSeconds: null, thresholdSeconds: 86400, isBreaching: true },
      },
    });

    expect(signals(fixture)[0]).toBe('⚠ No advisory feed has synced yet');
  });

  it('lists what changed since yesterday, each with where it is resolved', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened(ADMINISTERING);

    expect(changes(fixture)).toEqual([
      '847 artefacts ingested See them',
      '31 ingested with composition undetermined Why?',
      '2 waivers expiring soon Review',
    ]);
    expect(link(fixture, 'Review')).toBe('/supply/waivers');
    expect(link(fixture, 'See them')).toBe('/supply/artefacts');
  });

  it('shows no change feed to someone who is not shown one', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({ health: HEALTHY });

    expect(changes(fixture)).toEqual([]);
  });

  it('points a fresh install at Get started', async () => {
    await served(
      { overview: OVERVIEW },
      {
        mode: 'standalone',
        advisorySet: 0,
        gettingStarted: { done: 0, of: 5 },
      },
    );

    const fixture = await opened(ADMINISTERING);

    expect(link(fixture, 'Get started')).toBe('/supply/start');
  });

  it('announces politely when the overview cannot be read', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened(
      { type: 'urn:vauban:problem:overview-unavailable', detail: 'x', status: 503 },
      UNAVAILABLE,
    );

    const status = (fixture.nativeElement as HTMLElement).querySelector('[role="status"]');
    expect(status?.textContent).toContain('How the platform is working cannot be read for now.');
    expect(text(fixture)).not.toContain('Since yesterday');
  });
});
