import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { Clearing } from '@shared/no-match';
import { firstValueFrom } from 'rxjs';
import { AdvisoriesQuery, AdvisoriesService } from './advisories.service';

type Affordance = components['schemas']['Affordance'];
type KnownAdvisoriesView = components['schemas']['KnownAdvisoriesView'];
type KnownAdvisoryView = components['schemas']['KnownAdvisoryView'];
type Problem = components['schemas']['Problem'];

/** What narrows the advisories, as the person chose it; an empty value narrows nothing. */
export interface AdvisoryFilters {
  readonly named: string;
  readonly feed: string;
}

export const NO_FILTERS: AdvisoryFilters = { named: '', feed: '' };

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`The advisories cannot be read for now. Try again in a moment.`,
  status: 503,
};

/** Every advisory kept, as read so far, a page at a time. */
@Injectable()
export class KnownAdvisories {
  private readonly home = inject(ApiHome);
  private readonly server = inject(AdvisoriesService);

  readonly advisories = signal<KnownAdvisoryView[] | undefined>(undefined);
  readonly advisorySet = signal<number | undefined>(undefined);
  readonly refreshedAt = signal<string | undefined>(undefined);
  readonly feeds = signal<readonly string[]>([]);
  readonly more = signal<Affordance | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  readonly filters = signal<AdvisoryFilters>(NO_FILTERS);
  /** How many pass the filters: undefined until counted, null when they could not be. */
  readonly total = signal<number | null | undefined>(undefined);
  /** The reads from the first page so far, so an answer to an earlier one is dropped. */
  private timesRead = 0;
  /** The read from the first page whose next page is being read. */
  private readingMoreOf?: number;

  /** The filters in force, said in words, so a narrowed list never looks whole. */
  readonly statement = computed(() => {
    const { named, feed } = this.filters();
    if (named && feed) {
      return $localize`Showing the advisories ${feed}:feed: publishes that “${named}:name:” names, the last modified first.`;
    }
    if (named) {
      return $localize`Showing the advisories “${named}:name:” names, the last modified first.`;
    }
    return feed
      ? $localize`Showing every advisory ${feed}:feed: publishes, the last modified first.`
      : $localize`Showing every advisory, the last modified first.`;
  });

  /** Each filter in force, with the words of the button that clears it alone. */
  readonly clearings = computed<readonly Clearing[]>(() => {
    const { named, feed } = this.filters();
    return [
      ...(named ? [{ filter: 'named', label: $localize`Clear “${named}:name:”` }] : []),
      ...(feed ? [{ filter: 'feed', label: $localize`Clear ${feed}:feed:` }] : []),
    ];
  });

  readonly isOffered = computed(
    () => !!this.home.affordances().advisories || this.home.isUnreadable(),
  );

  /** Reads the advisories from the first page, through `filters`. */
  async filter(filters: AdvisoryFilters): Promise<void> {
    this.filters.set({ ...filters, named: filters.named.trim() });
    this.advisories.set(undefined);
    this.refusal.set(undefined);
    this.more.set(undefined);
    const offered = this.home.affordances().advisories;
    if (!offered) {
      if (this.home.isUnreadable()) {
        this.refusal.set(UNAVAILABLE);
      }
      return;
    }
    this.timesRead += 1;
    const page = await this.read(offered, queryOf(this.filters()));
    if (page) {
      this.advisories.set(page.advisories);
      this.advisorySet.set(page.advisorySet);
      this.refreshedAt.set(page.refreshedAt ?? undefined);
      this.feeds.set(page.feeds);
      this.more.set(page.next ?? undefined);
      await this.count(page.total);
    }
  }

  /** Drops one filter, keeping the other in force. */
  clear(filter: string): Promise<void> {
    return this.filter({ ...this.filters(), [filter]: '' });
  }

  async showMore(): Promise<void> {
    const offered = this.more();
    const asked = this.timesRead;
    if (!offered || this.readingMoreOf === asked) {
      return;
    }
    this.readingMoreOf = asked;
    const page = await this.read(offered);
    if (this.readingMoreOf === asked) {
      this.readingMoreOf = undefined;
    }
    if (page) {
      this.advisories.update((shown) => [...(shown ?? []), ...page.advisories]);
      this.more.set(page.next ?? undefined);
    }
  }

  private async count(offered: Affordance): Promise<void> {
    const asked = this.timesRead;
    this.total.set(undefined);
    const total = await firstValueFrom(this.server.total(offered)).catch(() => null);
    if (asked === this.timesRead) {
      this.total.set(total && total.advisories);
    }
  }

  /** A page read through `offered`; none when refused, or once the list is read anew. */
  private async read(
    offered: Affordance,
    filters?: AdvisoriesQuery,
  ): Promise<KnownAdvisoriesView | undefined> {
    const asked = this.timesRead;
    try {
      const page = await firstValueFrom(this.server.page(offered, filters));
      if (asked !== this.timesRead) {
        return undefined;
      }
      this.refusal.set(undefined);
      return page;
    } catch (refusal) {
      if (asked === this.timesRead) {
        const problem =
          refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
        this.refusal.set(problem?.detail ? problem : UNAVAILABLE);
      }
      return undefined;
    }
  }
}

/** The filters in force, as the query the server reads. */
function queryOf({ named, feed }: AdvisoryFilters): AdvisoriesQuery {
  return { ...(named && { named }), ...(feed && { feed }) };
}
