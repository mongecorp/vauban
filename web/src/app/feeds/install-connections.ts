import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { FeedsService } from './feeds.service';

type Affordance = components['schemas']['Affordance'];
type AdvisoryFeedsView = components['schemas']['AdvisoryFeedsView'];
type OutboundDestinationsView = components['schemas']['OutboundDestinationsView'];
type Problem = components['schemas']['Problem'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`This is unavailable for now. Try again in a moment.`,
  status: 503,
};

/** What the install syncs advisories from, and every destination it connects to. */
@Injectable()
export class InstallConnections {
  private readonly server = inject(FeedsService);
  private readonly home = inject(ApiHome);

  readonly feeds = signal<AdvisoryFeedsView | undefined>(undefined);
  readonly outbound = signal<OutboundDestinationsView | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);

  readonly isOffered = computed(() => {
    const offered = this.home.affordances();
    return !!(offered.advisoryFeeds || offered.outboundDestinations) || this.home.isUnreadable();
  });

  async load(): Promise<void> {
    if (this.home.isUnreadable()) {
      this.refusal.set(UNAVAILABLE);
      return;
    }
    const offered = this.home.affordances();
    await Promise.all([
      this.read(offered.advisoryFeeds, this.feeds),
      this.read(offered.outboundDestinations, this.outbound),
    ]);
  }

  private async read<T>(
    offered: Affordance | null | undefined,
    into: { set(value: T): void },
  ): Promise<void> {
    if (!offered) {
      return;
    }
    try {
      into.set(await firstValueFrom(this.server.read<T>(offered)));
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      this.refusal.set(problem?.detail ? problem : UNAVAILABLE);
    }
  }
}
