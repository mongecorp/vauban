import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { withSigns } from '@shared/sign.testing';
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
  parkedDeliveries: { count: 0, threshold: 0, isBreaching: false },
  unevaluatedPulls: { count: 0, threshold: 0, isBreaching: false },
  unavailablePulls: { count: 0, threshold: 0, isBreaching: false },
  degraded: [],
};

const ADMINISTERING = {
  health: HEALTHY,
  sinceYesterday: {
    ingested: 847,
    compositionUndetermined: 31,
    waiversExpiring: 2,
    becameNonCompliant: 4,
    becameNonCompliantUnder: 42,
    promotionsRefused: 3,
    newAdvisories: { count: 5, advisorySet: 42 },
  },
};

const QUIET = {
  health: HEALTHY,
  sinceYesterday: {
    ingested: 847,
    compositionUndetermined: 0,
    waiversExpiring: 0,
    becameNonCompliant: 0,
    promotionsRefused: 0,
  },
};

const NOTHING_CHANGED = {
  health: HEALTHY,
  sinceYesterday: { ...QUIET.sinceYesterday, ingested: 0 },
};

const FRESH_FRAME: FrameView = {
  mode: 'standalone',
  advisorySet: 0,
  gettingStarted: { done: 0, of: 5 },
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

  afterEach(() => {
    server.verify();
    sessionStorage.clear();
  });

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
    return Array.from(element.querySelectorAll('[aria-labelledby="health"] li'), (item) =>
      Array.from(item.children, (part) => (withSigns(part).textContent ?? '').trim()).join(' '),
    );
  }

  function changes(fixture: ComponentFixture<Overview>) {
    const element = fixture.nativeElement as HTMLElement;
    return Array.from(element.querySelectorAll('[aria-labelledby="since-yesterday"] li'), (item) =>
      Array.from(item.children, (part) => (withSigns(part).textContent ?? '').trim()).join(' '),
    );
  }

  function link(fixture: ComponentFixture<Overview>, name: string) {
    const element = fixture.nativeElement as HTMLElement;
    return Array.from(element.querySelectorAll('a'))
      .find((anchor) => anchor.textContent?.trim() === name)
      ?.getAttribute('href');
  }

  function banners(fixture: ComponentFixture<Overview>) {
    const element = fixture.nativeElement as HTMLElement;
    return Array.from(element.querySelectorAll('vb-banner'), (banner) =>
      Array.from(banner.querySelectorAll('p'), (line) =>
        (line.textContent ?? '').replace(/\s+/g, ' ').trim(),
      ),
    );
  }

  async function putOff(fixture: ComponentFixture<Overview>, index: number) {
    const element = fixture.nativeElement as HTMLElement;
    const banner = element.querySelectorAll('vb-banner')[index];
    Array.from(banner.querySelectorAll('button'))
      .find((button) => button.textContent?.trim() === 'Not now')
      ?.click();
    await fixture.whenStable();
    fixture.detectChanges();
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
      '✓ No pull refused since yesterday because policy could not be asked',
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
      '⚠ Outbox 25 min behind, past its 15 min threshold: check that work is running and keeping up',
      '✓ Feed 14 min old',
      '✓ No pull refused since yesterday because policy could not be asked',
      '✓ No pull served without a verdict since yesterday',
    ]);
  });

  it('says how many deliveries were given up on and how to release them, however recent the outbox', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        parkedDeliveries: { count: 2, threshold: 0, isBreaching: true },
      },
    });

    expect(signals(fixture)[0]).toBe(
      '⚠ Outbox 3 s behind; 2 deliveries were given up on: release them by the documentation’s steps for VaubanOutboxParked',
    );
  });

  it('says one delivery given up on in the singular', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        parkedDeliveries: { count: 1, threshold: 0, isBreaching: true },
      },
    });

    expect(signals(fixture)[0]).toContain('; 1 delivery was given up on: release it by');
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
      '⚠ 3 pulls served without a verdict since yesterday, which enforcement did not judge See not evaluated',
    );
  });

  it('names the pulls refused because policy could not be asked, from the first, with what to check', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        unavailablePulls: { count: 1, threshold: 0, isBreaching: true },
      },
    });

    expect(signals(fixture)[0]).toBe(
      '⚠ 1 pull refused since yesterday because policy could not be asked: check serve’s log, and that serve can reach its database',
    );
  });

  it('puts the pulls refused because policy could not be asked before those served without a verdict when both are past their threshold', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        unevaluatedPulls: { count: 3, threshold: 0, isBreaching: true },
        unavailablePulls: { count: 1, threshold: 0, isBreaching: true },
      },
    });

    expect(signals(fixture).slice(0, 2)).toEqual([
      '⚠ 1 pull refused since yesterday because policy could not be asked: check serve’s log, and that serve can reach its database',
      '⚠ 3 pulls served without a verdict since yesterday, which enforcement did not judge See not evaluated',
    ]);
  });

  it('counts the pulls refused because policy could not be asked', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        unavailablePulls: { count: 4, threshold: 0, isBreaching: true },
      },
    });

    expect(signals(fixture)[0]).toContain('⚠ 4 pulls refused since yesterday');
  });

  it('says when no feed is synced', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        feed: { ageSeconds: null, thresholdSeconds: 86400, isBreaching: true },
      },
    });

    expect(signals(fixture)[0]).toBe('⚠ No feed keeps the advisories up to date Check the feeds');
  });

  it('lists what changed since yesterday, verdict changes first, each with its sign and where it is resolved', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened(ADMINISTERING);

    expect(changes(fixture)).toEqual([
      '✕ 4 released artefacts became non-compliant, under advisory set 42 See which',
      '✕ 3 promotions refused See promotions',
      '⚠ 5 advisories new in advisory set 42 See findings',
      '⚠ 2 waivers expiring soon Review',
      '✓ 847 artefacts ingested See them',
      '? 31 ingested with composition undetermined Why?',
    ]);
    expect(link(fixture, 'Review')).toBe('/supply/waivers');
    expect(link(fixture, 'See them')).toBe('/supply/artefacts');
    expect(link(fixture, 'See which')).toBe('/supply/advisories/42');
    expect(link(fixture, 'See promotions')).toBe('/supply/audit?action=promote');
    expect(link(fixture, 'See findings')).toBe('/supply/findings');
    expect(link(fixture, 'Why?')).toBe('/supply/artefacts?composition=undetermined');
  });

  it('says one advisory new in the advisory set in the singular', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      ...QUIET,
      sinceYesterday: { ...QUIET.sinceYesterday, newAdvisories: { count: 1, advisorySet: 42 } },
    });

    expect(changes(fixture)[0]).toBe('⚠ 1 advisory new in advisory set 42 See findings');
  });

  it('says only what was ingested on a quiet day', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened(QUIET);

    expect(changes(fixture)).toEqual(['✓ 847 artefacts ingested See them']);
  });

  it('says nothing changed since yesterday, pointing at Get started while it is offered', async () => {
    await served({ overview: OVERVIEW }, FRESH_FRAME);

    const fixture = await opened(NOTHING_CHANGED);

    expect(changes(fixture)).toEqual([]);
    expect(text(fixture)).toContain('Nothing changed since yesterday.');
    expect(link(fixture, 'Get started')).toBe('/supply/start');
  });

  it('says nothing changed since yesterday without Get started once it is done', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened(NOTHING_CHANGED);

    expect(text(fixture)).toContain('Nothing changed since yesterday.');
    expect(link(fixture, 'Get started')).toBeUndefined();
  });

  it('leads the feed signal to the feeds that resolve it while it breaches', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        feed: { ageSeconds: 100000, thresholdSeconds: 86400, isBreaching: true },
      },
    });

    expect(link(fixture, 'Check the feeds')).toBe('/supply/settings/feeds');
  });

  it('offers no resolution while there is nothing behind it', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({ health: HEALTHY });

    expect(link(fixture, 'Check the feeds')).toBeUndefined();
    expect(link(fixture, 'See not evaluated')).toBeUndefined();
  });

  it('leads to the artefacts not evaluated whenever a pull was served without a verdict', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        unevaluatedPulls: { count: 2, threshold: 5, isBreaching: false },
      },
    });

    expect(link(fixture, 'See not evaluated')).toBe('/supply/artefacts?verdict=unevaluable');
  });

  it('leads the artefacts that became non-compliant to the non-compliant ones when no advisory set is named', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      ...ADMINISTERING,
      sinceYesterday: { ...ADMINISTERING.sinceYesterday, becameNonCompliantUnder: undefined },
    });

    expect(link(fixture, 'See which')).toBe('/supply/artefacts?verdict=non-compliant');
  });

  it('leads the pulls served without a verdict to the artefacts not evaluated', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        unevaluatedPulls: { count: 3, threshold: 0, isBreaching: true },
      },
    });

    expect(link(fixture, 'See not evaluated')).toBe('/supply/artefacts?verdict=unevaluable');
  });

  it('shows no change feed to someone who is not shown one', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({ health: HEALTHY });

    expect(changes(fixture)).toEqual([]);
  });

  it('points at Get started only once nothing changed', async () => {
    await served({ overview: OVERVIEW }, FRESH_FRAME);

    const fixture = await opened(ADMINISTERING);

    expect(link(fixture, 'Get started')).toBeUndefined();
  });

  it('says no layer is degraded when every signal holds', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({ health: HEALTHY });

    expect(text(fixture)).not.toContain('Degraded');
  });

  it('announces politely, in a banner, which layer is degraded, for how long, and what still works', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        unevaluatedPulls: { count: 2, threshold: 0, isBreaching: true },
        degraded: [{ layer: 'pullEnforcement', forSeconds: 3600 }],
      },
    });

    const status = (fixture.nativeElement as HTMLElement).querySelector('[role="status"]');
    expect(status?.getAttribute('aria-live')).toBe('polite');
    expect(banners(fixture)).toEqual([
      [
        'Degraded: pull enforcement, for 1 h',
        'In repositories that enforce policy, a pull is refused for now when policy could not be asked: it can be retried, and it is not a policy refusal. A pull whose artefact policy could not evaluate is served without a verdict. Other repositories serve as usual.',
      ],
    ]);
  });

  it("puts a degraded layer's banner off for this visit when the person says not now", async () => {
    await served({ overview: OVERVIEW });
    const fixture = await opened({
      health: { ...HEALTHY, degraded: [{ layer: 'eventDelivery', forSeconds: 600 }] },
    });

    await putOff(fixture, 0);

    expect(banners(fixture)).toEqual([]);
  });

  it('keeps a put-off banner away on the next visit within the session', async () => {
    await served({ overview: OVERVIEW });
    const degraded = {
      health: { ...HEALTHY, degraded: [{ layer: 'eventDelivery', forSeconds: 600 }] },
    };
    await putOff(await opened(degraded), 0);

    const visitedAgain = await opened(degraded);

    expect(banners(visitedAgain)).toEqual([]);
  });

  it('shows a put-off banner again once its layer recovered and degrades anew', async () => {
    await served({ overview: OVERVIEW });
    const degraded = {
      health: { ...HEALTHY, degraded: [{ layer: 'eventDelivery', forSeconds: 600 }] },
    };
    await putOff(await opened(degraded), 0);
    await opened({ health: HEALTHY });

    const degradedAnew = await opened(degraded);

    expect(banners(degradedAnew).map(([title]) => title)).toEqual([
      'Degraded: event delivery, for 10 min',
    ]);
  });

  it('keeps the other degraded layers in view when one is put off', async () => {
    await served({ overview: OVERVIEW });
    const fixture = await opened({
      health: {
        ...HEALTHY,
        degraded: [
          { layer: 'advisoryFeeds', forSeconds: null },
          { layer: 'eventDelivery', forSeconds: 600 },
        ],
      },
    });

    await putOff(fixture, 0);

    expect(banners(fixture).map(([title]) => title)).toEqual([
      'Degraded: event delivery, for 10 min',
    ]);
  });

  it('says what still works while the advisory feeds or the event delivery are degraded', async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened({
      health: {
        ...HEALTHY,
        degraded: [
          { layer: 'advisoryFeeds', forSeconds: null },
          { layer: 'eventDelivery', forSeconds: 120 },
        ],
      },
    });

    expect(banners(fixture)).toEqual([
      [
        'Degraded: advisory feeds',
        'Pulls and pushes are served, and artefacts are judged against the advisory set last synced.',
      ],
      [
        'Degraded: event delivery, for 2 min',
        'Pulls and pushes are served. What is pushed is composed and judged once its delivery succeeds: when delivery catches up, or when one given up on is released. Until then, an enforced repository does not serve it, and any other serves it without a verdict.',
      ],
    ]);
  });

  it("shows an unreadable overview in the server's words, with its problem type to copy", async () => {
    await served({ overview: OVERVIEW });

    const fixture = await opened(
      {
        type: 'urn:vauban:problem:overview-unavailable',
        detail: 'How the platform is working cannot be read for now.',
        status: 503,
      },
      UNAVAILABLE,
    );

    const alert = (fixture.nativeElement as HTMLElement).querySelector('[role="alert"]');
    expect(alert?.textContent).toContain('How the platform is working cannot be read for now.');
    expect(alert?.textContent).toContain('urn:vauban:problem:overview-unavailable');
    expect(text(fixture)).not.toContain('Since yesterday');
  });

  it('says how the platform is working cannot be read for now when the home cannot be read', async () => {
    await served({ overview: OVERVIEW });
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(Overview);
    fixture.detectChanges();
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'How the platform is working cannot be read for now.',
    );
  });
});
