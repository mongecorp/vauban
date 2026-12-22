import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { StorageAndCacheService } from './storage-and-cache.service';

type CacheSignalsView = components['schemas']['CacheSignalsView'];
type Problem = components['schemas']['Problem'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`This is unavailable for now. Try again in a moment.`,
  status: 503,
};

/** What the read cache did over the last day, read through the link the home offers. */
@Injectable()
export class CacheActivity {
  private readonly server = inject(StorageAndCacheService);
  private readonly home = inject(ApiHome);

  readonly signals = signal<CacheSignalsView | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);

  readonly isOffered = computed(
    () => !!this.home.affordances().cacheSignals || this.home.isUnreadable(),
  );

  async load(): Promise<void> {
    const offered = this.home.affordances().cacheSignals;
    if (!offered) {
      if (this.home.isUnreadable()) {
        this.refusal.set(UNAVAILABLE);
      }
      return;
    }
    try {
      this.signals.set(await firstValueFrom(this.server.cacheSignals(offered)));
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      this.refusal.set(problem?.detail ? problem : UNAVAILABLE);
    }
  }
}
