import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { spoken } from '@shared/spoken';
import { FrameState } from '../shell/frame-state';
import { OverviewService } from './overview.service';

type OverviewView = components['schemas']['OverviewView'];
type OverviewSignal = components['schemas']['OverviewSignal'];
type OverviewCount = components['schemas']['OverviewCount'];
type OverviewDegradation = components['schemas']['OverviewDegradation'];
type OverviewChanges = components['schemas']['OverviewChanges'];
type DegradedLayer = components['schemas']['DegradedLayer'];
type Problem = components['schemas']['Problem'];

/** Where the layers put off for this browser session are kept. */
const PUT_OFF_KEY = 'vauban.overview.put-off';

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`How the platform is working cannot be read for now.`,
  status: 503,
};

/** A screen that resolves what a row says, and the words that lead to it. */
export interface Resolution {
  readonly route: string;
  readonly query?: Readonly<Record<string, string>>;
  readonly label: string;
}

/** A health signal as a sentence, whether it is past its threshold, and where it is resolved. */
export interface HealthSignal {
  readonly sentence: string;
  readonly isBreaching: boolean;
  readonly resolution?: Resolution;
}

function feed(signal: OverviewSignal): string {
  if (signal.ageSeconds === null || signal.ageSeconds === undefined) {
    return $localize`No advisory feed has synced yet`;
  }
  const age = spoken(signal.ageSeconds);
  if (!signal.isBreaching) {
    return $localize`Feed ${age}:age: old`;
  }
  const threshold = spoken(signal.thresholdSeconds);
  return $localize`Feed ${age}:age: old, past its ${threshold}:threshold: threshold`;
}

function outbox(signal: OverviewSignal): string {
  if (signal.ageSeconds === null || signal.ageSeconds === undefined) {
    return $localize`No advisory outbox has synced yet`;
  }
  const age = spoken(signal.ageSeconds);
  if (!signal.isBreaching) {
    return $localize`Outbox ${age}:age: behind`;
  }
  const threshold = spoken(signal.thresholdSeconds);
  return $localize`Outbox ${age}:age: behind, past its ${threshold}:threshold: threshold: check that work is running and keeping up`;
}

function unevaluated(pulls: OverviewCount): string {
  const count = pulls.count;
  if (count === 0) {
    return $localize`No pull served without a verdict since yesterday`;
  }
  if (pulls.isBreaching) {
    return count === 1
      ? $localize`1 pull served without a verdict since yesterday, which enforcement did not judge`
      : $localize`${count}:count: pulls served without a verdict since yesterday, which enforcement did not judge`;
  }
  return count === 1
    ? $localize`1 pull served without a verdict since yesterday`
    : $localize`${count}:count: pulls served without a verdict since yesterday`;
}

/** A layer degraded because its signal breaches: since how long, and what still works. */
export interface Degradation {
  readonly layer: DegradedLayer;
  readonly title: string;
  readonly stillWorks: string;
}

/** A change since yesterday: how many, its sign, the sentence, and where it is resolved. */
export interface Change {
  readonly count: number;
  readonly sign: '✕' | '⚠' | '✓';
  readonly sentence: string;
  readonly resolution: Resolution;
}

function degradation(degraded: OverviewDegradation): Degradation {
  const span = degraded.forSeconds == null ? undefined : spoken(degraded.forSeconds);
  switch (degraded.layer) {
    case 'advisoryFeeds':
      return {
        layer: degraded.layer,
        title: span
          ? $localize`Degraded: advisory feeds, for ${span}:for:`
          : $localize`Degraded: advisory feeds`,
        stillWorks: $localize`Pulls and pushes are served, and artefacts are judged against the advisory set last synced.`,
      };
    case 'eventDelivery':
      return {
        layer: degraded.layer,
        title: span
          ? $localize`Degraded: event delivery, for ${span}:for:`
          : $localize`Degraded: event delivery`,
        stillWorks: $localize`Pulls and pushes are served. What is pushed is composed and judged once delivery catches up; until then, a pull of it is served without a verdict.`,
      };
    case 'pullEnforcement':
      return {
        layer: degraded.layer,
        title: span
          ? $localize`Degraded: pull enforcement, for ${span}:for:`
          : $localize`Degraded: pull enforcement`,
        stillWorks: $localize`Pulls were served without a verdict. Being unevaluable is not a refusal: those pulls were served, and their artefacts will be judged.`,
      };
  }
}

function changesFrom(changes: OverviewChanges): Change[] {
  const under = changes.becameNonCompliantUnder;
  const all: Change[] = [
    {
      count: changes.becameNonCompliant,
      sign: '✕',
      sentence:
        under === null || under === undefined
          ? $localize`${changes.becameNonCompliant}:count: released artefacts became non-compliant`
          : $localize`${changes.becameNonCompliant}:count: released artefacts became non-compliant, under advisory set ${under}:set:`,
      resolution:
        under === null || under === undefined
          ? {
              route: '/supply/artefacts',
              query: { verdict: 'non-compliant' },
              label: $localize`See which`,
            }
          : { route: `/supply/advisories/${under}`, label: $localize`See which` },
    },
    {
      count: changes.promotionsRefused,
      sign: '✕',
      sentence: $localize`${changes.promotionsRefused}:count: promotions refused`,
      resolution: {
        route: '/supply/audit',
        query: { action: 'promote' },
        label: $localize`See promotions`,
      },
    },
    {
      count: changes.waiversExpiring,
      sign: '⚠',
      sentence: $localize`${changes.waiversExpiring}:count: waivers expiring soon`,
      resolution: { route: '/supply/waivers', label: $localize`Review` },
    },
    {
      count: changes.ingested,
      sign: '✓',
      sentence: $localize`${changes.ingested}:count: artefacts ingested`,
      resolution: { route: '/supply/artefacts', label: $localize`See them` },
    },
    {
      count: changes.compositionUndetermined,
      sign: '⚠',
      sentence: $localize`${changes.compositionUndetermined}:count: ingested with composition undetermined`,
      resolution: {
        route: '/supply/artefacts',
        query: { composition: 'undetermined' },
        label: $localize`Why?`,
      },
    },
  ];
  return all.filter((change) => change.count > 0);
}

/** How the platform is working today: the health strip and what changed. */
@Injectable()
export class PlatformToday {
  private readonly server = inject(OverviewService);
  private readonly home = inject(ApiHome);
  private readonly frame = inject(FrameState);
  private readonly read = signal<OverviewView | undefined>(undefined);

  private readonly putOff = signal<readonly DegradedLayer[]>(rememberedPutOff());

  readonly refusal = signal<Problem | undefined>(undefined);

  /** What changed since yesterday, verdict changes first, leaving out what did not happen. */
  readonly changes = computed(() => {
    const changes = this.read()?.sinceYesterday;
    return changes ? changesFrom(changes) : undefined;
  });

  readonly isGetStartedOffered = computed(() => !!this.frame.view()?.gettingStarted);

  /** Each degraded layer not put off on this visit, in the strip's order. */
  readonly degraded = computed(() =>
    (this.read()?.health.degraded ?? [])
      .filter((degraded) => !this.putOff().includes(degraded.layer))
      .map(degradation),
  );

  readonly signals = computed<readonly HealthSignal[]>(() => {
    const health = this.read()?.health;
    if (!health) {
      return [];
    }
    const signals = [
      {
        sentence: feed(health.feed),
        isBreaching: health.feed.isBreaching,
        resolution: health.feed.isBreaching
          ? { route: '/supply/settings/feeds', label: $localize`Check the feeds` }
          : undefined,
      },
      {
        sentence: outbox(health.outbox),
        isBreaching: health.outbox.isBreaching,
      },
      {
        sentence: unevaluated(health.unevaluatedPulls),
        isBreaching: health.unevaluatedPulls.isBreaching,
        resolution:
          health.unevaluatedPulls.count > 0
            ? {
                route: '/supply/artefacts',
                query: { verdict: 'pending' },
                label: $localize`See pending`,
              }
            : undefined,
      },
    ];
    return [...signals.filter((s) => s.isBreaching), ...signals.filter((s) => !s.isBreaching)];
  });

  async load(): Promise<void> {
    const offered = this.home.affordances().overview;
    if (!offered) {
      return;
    }
    try {
      const view = await firstValueFrom(this.server.read(offered));
      this.read.set(view);
      const degraded = view.health.degraded.map((each) => each.layer);
      this.remember(this.putOff().filter((layer) => degraded.includes(layer)));
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
    }
  }

  /** Leaves a degraded layer's banner out for the browser session, while the layer stays so. */
  putOffBanner(layer: DegradedLayer): void {
    this.remember([...this.putOff(), layer]);
  }

  private remember(layers: readonly DegradedLayer[]): void {
    this.putOff.set(layers);
    try {
      sessionStorage.setItem(PUT_OFF_KEY, JSON.stringify(layers));
    } catch {
      return;
    }
  }
}

function problemOf(refusal: unknown): Problem {
  const problem = refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
  return problem?.detail ? problem : UNAVAILABLE;
}

function rememberedPutOff(): readonly DegradedLayer[] {
  try {
    const kept: unknown = JSON.parse(sessionStorage.getItem(PUT_OFF_KEY) ?? '[]');
    return Array.isArray(kept) ? (kept as DegradedLayer[]) : [];
  } catch {
    return [];
  }
}
