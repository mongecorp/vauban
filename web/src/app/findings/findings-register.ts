import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { PutOffLayers } from '@core/put-off-layers/put-off-layers';
import { firstValueFrom } from 'rxjs';
import { FindingsService } from './findings.service';

type Affordance = components['schemas']['Affordance'];
type FindingsRegisterView = components['schemas']['FindingsRegisterView'];
type OverviewDegradation = components['schemas']['OverviewDegradation'];
type Problem = components['schemas']['Problem'];
type RegisteredAdvisoryView = components['schemas']['RegisteredAdvisoryView'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`The findings cannot be read for now. Try again in a moment.`,
  status: 503,
};

/** The findings register as read so far, a page at a time, all as of one advisory set. */
@Injectable()
export class FindingsRegister {
  private readonly home = inject(ApiHome);
  private readonly server = inject(FindingsService);
  private readonly putOff = inject(PutOffLayers);

  readonly advisories = signal<RegisteredAdvisoryView[] | undefined>(undefined);
  /** The advisory set every row shown was counted against. */
  readonly advisorySet = signal<number | undefined>(undefined);
  readonly refreshedAt = signal<string | undefined>(undefined);
  readonly more = signal<Affordance | undefined>(undefined);
  /** A newer advisory set the next page was counted against: its rows are not mixed in. */
  readonly newerSet = signal<number | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  readonly staleFeeds = signal<readonly OverviewDegradation[]>([]);
  /** The rows expanded to what they affect, by feed and advisory. */
  readonly expanded = signal<ReadonlySet<string>>(new Set());
  readonly isOffered = computed(
    () => !!this.home.affordances().findings || this.home.isUnreadable(),
  );

  async load(): Promise<void> {
    await Promise.all([this.readFromTheStart(), this.readFreshness()]);
  }

  /** Reads the register from its first page, as of whichever advisory set is current. */
  async readFromTheStart(): Promise<void> {
    const offered = this.home.affordances().findings;
    if (!offered) {
      if (this.home.isUnreadable()) {
        this.refusal.set(UNAVAILABLE);
      }
      return;
    }
    this.newerSet.set(undefined);
    const page = await this.read(offered);
    if (page) {
      this.advisories.set(page.advisories);
      this.advisorySet.set(page.advisorySet);
      this.refreshedAt.set(page.refreshedAt ?? undefined);
      this.more.set(page.next ?? undefined);
    }
  }

  /** Expands a row to what its advisory affects, or folds it away. */
  toggle(row: RegisteredAdvisoryView): void {
    const key = keyOf(row);
    this.expanded.update((shown) => {
      const next = new Set(shown);
      if (!next.delete(key)) {
        next.add(key);
      }
      return next;
    });
  }

  isExpanded(row: RegisteredAdvisoryView): boolean {
    return this.expanded().has(keyOf(row));
  }

  async showMore(): Promise<void> {
    const offered = this.more();
    const page = offered && (await this.read(offered));
    if (!page) {
      return;
    }
    if (page.advisorySet !== this.advisorySet()) {
      this.newerSet.set(page.advisorySet);
      this.more.set(undefined);
      return;
    }
    this.advisories.update((shown) => [...(shown ?? []), ...page.advisories]);
    this.more.set(page.next ?? undefined);
  }

  private async read(offered: Affordance): Promise<FindingsRegisterView | undefined> {
    try {
      const page = await firstValueFrom(this.server.register(offered));
      this.refusal.set(undefined);
      return page;
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      this.refusal.set(problem?.detail ? problem : UNAVAILABLE);
      return undefined;
    }
  }

  private async readFreshness(): Promise<void> {
    const offered = this.home.affordances().overview;
    if (!offered) {
      return;
    }
    try {
      const degraded = (await firstValueFrom(this.server.overview(offered))).health.degraded;
      this.putOff.keepOnly(degraded.map((each) => each.layer));
      this.staleFeeds.set(degraded.filter((each) => each.layer === 'advisoryFeeds'));
    } catch {
      this.staleFeeds.set([]);
    }
  }
}

function keyOf(row: RegisteredAdvisoryView): string {
  return `${row.feed}/${row.advisory}`;
}
