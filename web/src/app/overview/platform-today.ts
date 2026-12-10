import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { FrameState } from '../shell/frame-state';
import { OverviewService } from './overview.service';

type OverviewView = components['schemas']['OverviewView'];
type OverviewSignal = components['schemas']['OverviewSignal'];
type OverviewCount = components['schemas']['OverviewCount'];

/** A screen that resolves what a row says, and the words that lead to it. */
export interface Resolution {
  readonly route: string;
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
    return `${seconds} s`;
  }
  if (seconds < HOUR) {
    return `${Math.floor(seconds / MINUTE)} min`;
  }
  if (seconds < TWO_DAYS) {
    return `${Math.floor(seconds / HOUR)} h`;
  }
  return `${Math.floor(seconds / (24 * HOUR))} d`;
}

function sentence(
  signal: OverviewSignal,
  name: string,
  measured: (age: string) => string,
  check?: string,
) {
  if (signal.ageSeconds === null || signal.ageSeconds === undefined) {
    return `No advisory ${name.toLowerCase()} has synced yet`;
  }
  const said = `${name} ${measured(spoken(signal.ageSeconds))}`;
  if (!signal.isBreaching) {
    return said;
  }
  const breaching = `${said}, past its ${spoken(signal.thresholdSeconds)} threshold`;
  return check ? `${breaching}: ${check}` : breaching;
}

function unevaluated(pulls: OverviewCount): string {
  if (pulls.count === 0) {
    return 'No pull served without a verdict since yesterday';
  }
  const said = `${pulls.count} ${pulls.count === 1 ? 'pull' : 'pulls'} served without a verdict since yesterday`;
  return pulls.isBreaching ? `${said}, which enforcement did not judge` : said;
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
        sentence: sentence(health.feed, 'Feed', (age) => `${age} old`),
        isBreaching: health.feed.isBreaching,
        resolution: { route: '/supply/settings/feeds', label: 'Check the feeds' },
      },
      {
        sentence: sentence(
          health.outbox,
          'Outbox',
          (age) => `${age} behind`,
          'check that work is running and keeping up',
        ),
        isBreaching: health.outbox.isBreaching,
      },
      {
        sentence: unevaluated(health.unevaluatedPulls),
        isBreaching: health.unevaluatedPulls.isBreaching,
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
