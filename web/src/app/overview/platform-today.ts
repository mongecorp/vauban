import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { PutOffLayers } from '@core/put-off-layers/put-off-layers';
import { SignName } from '@shared/sign';
import { spoken } from '@shared/spoken';
import { FrameState } from '../shell/frame-state';
import { OverviewService } from './overview.service';

type OverviewView = components['schemas']['OverviewView'];
type OverviewSignal = components['schemas']['OverviewSignal'];
type OverviewCount = components['schemas']['OverviewCount'];
type OverviewChanges = components['schemas']['OverviewChanges'];
type OverviewNewAdvisories = components['schemas']['OverviewNewAdvisories'];
type Problem = components['schemas']['Problem'];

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
    return $localize`No feed keeps the advisories up to date`;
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

/** The outbox's age, then the deliveries given up on, which its age leaves out. */
function eventDelivery(signal: OverviewSignal, parked: OverviewCount): string {
  const behind = outbox(signal);
  if (parked.count === 0) {
    return behind;
  }
  return parked.count === 1
    ? $localize`${behind}:behind:; 1 delivery was given up on: release it by the documentation’s steps for VaubanOutboxParked`
    : $localize`${behind}:behind:; ${parked.count}:count: deliveries were given up on: release them by the documentation’s steps for VaubanOutboxParked`;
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

function unavailable(pulls: OverviewCount): string {
  const count = pulls.count;
  if (count === 0) {
    return $localize`No pull refused since yesterday because policy could not be asked`;
  }
  return count === 1
    ? $localize`1 pull refused since yesterday because policy could not be asked: check serve’s log, and that serve can reach its database`
    : $localize`${count}:count: pulls refused since yesterday because policy could not be asked: check serve’s log, and that serve can reach its database`;
}

/** A change since yesterday: how many, its sign, the sentence, and where it is resolved. */
export interface Change {
  readonly count: number;
  readonly sign: SignName;
  readonly sentence: string;
  readonly resolution: Resolution;
}

/** The advisories new in the advisory set in force, when it was committed since yesterday. */
function newIn(advisories: OverviewNewAdvisories | null | undefined): Change[] {
  if (!advisories) {
    return [];
  }
  const { count, advisorySet } = advisories;
  return [
    {
      count,
      sign: 'signAttention',
      sentence:
        count === 1
          ? $localize`1 advisory new in advisory set ${advisorySet}:set:`
          : $localize`${count}:count: advisories new in advisory set ${advisorySet}:set:`,
      resolution: { route: '/supply/findings', label: $localize`See findings` },
    },
  ];
}

function changesFrom(changes: OverviewChanges): Change[] {
  const under = changes.becameNonCompliantUnder;
  const all: Change[] = [
    {
      count: changes.becameNonCompliant,
      sign: 'signCross',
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
      sign: 'signCross',
      sentence: $localize`${changes.promotionsRefused}:count: promotions refused`,
      resolution: {
        route: '/supply/audit',
        query: { action: 'promote' },
        label: $localize`See promotions`,
      },
    },
    ...newIn(changes.newAdvisories),
    {
      count: changes.waiversExpiring,
      sign: 'signAttention',
      sentence: $localize`${changes.waiversExpiring}:count: waivers expiring soon`,
      resolution: { route: '/supply/waivers', label: $localize`Review` },
    },
    {
      count: changes.ingested,
      sign: 'signCheck',
      sentence: $localize`${changes.ingested}:count: artefacts ingested`,
      resolution: { route: '/supply/artefacts', label: $localize`See them` },
    },
    {
      count: changes.compositionUndetermined,
      sign: 'signQuestion',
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

  private readonly putOff = inject(PutOffLayers);

  readonly refusal = signal<Problem | undefined>(undefined);

  /** What changed since yesterday, verdict changes first, leaving out what did not happen. */
  readonly changes = computed(() => {
    const changes = this.read()?.sinceYesterday;
    return changes ? changesFrom(changes) : undefined;
  });

  readonly isGetStartedOffered = computed(() => !!this.frame.view()?.gettingStarted);

  /** Each degraded layer, in the strip's order. */
  readonly degraded = computed(() => this.read()?.health.degraded ?? []);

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
        sentence: eventDelivery(health.outbox, health.parkedDeliveries),
        isBreaching: health.outbox.isBreaching || health.parkedDeliveries.isBreaching,
      },
      {
        sentence: unavailable(health.unavailablePulls),
        isBreaching: health.unavailablePulls.isBreaching,
      },
      {
        sentence: unevaluated(health.unevaluatedPulls),
        isBreaching: health.unevaluatedPulls.isBreaching,
        resolution:
          health.unevaluatedPulls.count > 0
            ? {
                route: '/supply/artefacts',
                query: { verdict: 'unevaluable' },
                label: $localize`See not evaluated`,
              }
            : undefined,
      },
    ];
    return [...signals.filter((s) => s.isBreaching), ...signals.filter((s) => !s.isBreaching)];
  });

  readonly isBreaching = computed(() => this.signals().some((signal) => signal.isBreaching));

  async load(): Promise<void> {
    const offered = this.home.affordances().overview;
    if (!offered) {
      if (this.home.isUnreadable()) {
        this.refusal.set(UNAVAILABLE);
      }
      return;
    }
    try {
      const view = await firstValueFrom(this.server.read(offered));
      this.read.set(view);
      this.putOff.keepOnly(view.health.degraded.map((each) => each.layer));
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
    }
  }
}

function problemOf(refusal: unknown): Problem {
  const problem = refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
  return problem?.detail ? problem : UNAVAILABLE;
}
