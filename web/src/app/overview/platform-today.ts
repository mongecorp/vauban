import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { FrameState } from '../shell/frame-state';
import { OverviewService } from './overview.service';

type OverviewView = components['schemas']['OverviewView'];
type OverviewSignal = components['schemas']['OverviewSignal'];
type OverviewCount = components['schemas']['OverviewCount'];
type OverviewDegradation = components['schemas']['OverviewDegradation'];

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

const MINUTE = 60;
const HOUR = 60 * MINUTE;
const TWO_DAYS = 48 * HOUR;

/** An age in the largest unit that keeps it readable: seconds, minutes, hours, then days. */
export function spoken(seconds: number): string {
  if (seconds < MINUTE) {
    return $localize`${seconds}:seconds: s`;
  }
  if (seconds < HOUR) {
    return $localize`${Math.floor(seconds / MINUTE)}:minutes: min`;
  }
  if (seconds < TWO_DAYS) {
    return $localize`${Math.floor(seconds / HOUR)}:hours: h`;
  }
  return $localize`${Math.floor(seconds / (24 * HOUR))}:days: d`;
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

/** A degraded layer, how long it has been so, and what still works, in one statement. */
function degradation(degraded: OverviewDegradation): string {
  const span = degraded.forSeconds == null ? undefined : spoken(degraded.forSeconds);
  switch (degraded.layer) {
    case 'advisoryFeeds':
      return span
        ? $localize`Degraded: advisory feeds, for ${span}:for:. Pulls and pushes are served, and artefacts are judged against the advisory set last synced.`
        : $localize`Degraded: advisory feeds. Pulls and pushes are served, and artefacts are judged against the advisory set last synced.`;
    case 'eventDelivery':
      return span
        ? $localize`Degraded: event delivery, for ${span}:for:. Pulls and pushes are served. What is pushed is composed and judged once delivery catches up; until then, a pull of it is served without a verdict.`
        : $localize`Degraded: event delivery. Pulls and pushes are served. What is pushed is composed and judged once delivery catches up; until then, a pull of it is served without a verdict.`;
    case 'pullEnforcement':
      return span
        ? $localize`Degraded: pull enforcement, for ${span}:for:. Pulls were served without a verdict. Being unevaluable is not a refusal: those pulls were served, and their artefacts will be judged.`
        : $localize`Degraded: pull enforcement. Pulls were served without a verdict. Being unevaluable is not a refusal: those pulls were served, and their artefacts will be judged.`;
  }
}

/** How the platform is working today: the health strip and what changed. */
@Injectable()
export class PlatformToday {
  private readonly server = inject(OverviewService);
  private readonly home = inject(ApiHome);
  private readonly frame = inject(FrameState);
  private readonly read = signal<OverviewView | undefined>(undefined);

  readonly isUnreadable = signal(false);

  readonly changes = computed(() => this.read()?.sinceYesterday);

  /** Each degraded layer, said with what still works, in the strip's order. */
  readonly degraded = computed(() => (this.read()?.health.degraded ?? []).map(degradation));

  /** The advisory set whose changes list the released artefacts it made non-compliant. */
  readonly becameNonCompliantAt = computed(() => {
    const under = this.changes()?.becameNonCompliantUnder;
    return under === null || under === undefined ? undefined : `/supply/advisories/${under}`;
  });

  readonly isFreshInstall = computed(() => !!this.frame.view()?.gettingStarted);

  readonly signals = computed<readonly HealthSignal[]>(() => {
    const health = this.read()?.health;
    if (!health) {
      return [];
    }
    const signals = [
      {
        sentence: feed(health.feed),
        isBreaching: health.feed.isBreaching,
        resolution: { route: '/supply/settings/feeds', label: $localize`Check the feeds` },
      },
      {
        sentence: outbox(health.outbox),
        isBreaching: health.outbox.isBreaching,
      },
      {
        sentence: unevaluated(health.unevaluatedPulls),
        isBreaching: health.unevaluatedPulls.isBreaching,
        resolution: {
          route: '/supply/artefacts',
          query: { verdict: 'pending' },
          label: $localize`See pending`,
        },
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
      this.read.set(await firstValueFrom(this.server.read(offered)));
    } catch {
      this.isUnreadable.set(true);
    }
  }
}
