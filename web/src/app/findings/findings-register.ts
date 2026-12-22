import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { PutOffLayers } from '@core/put-off-layers/put-off-layers';
import { Clearing } from '@shared/no-match';
import { firstValueFrom } from 'rxjs';
import { FindingsQuery, FindingsService } from './findings.service';

type Affordance = components['schemas']['Affordance'];
type FindingsRegisterView = components['schemas']['FindingsRegisterView'];
type FindingsTotalView = components['schemas']['FindingsTotalView'];
type OverviewDegradation = components['schemas']['OverviewDegradation'];
type Problem = components['schemas']['Problem'];
type RegisteredAdvisoryView = components['schemas']['RegisteredAdvisoryView'];

/** What narrows the register, as the person chose it; an empty value narrows nothing. */
export interface FindingsFilters {
  readonly severity: string;
  readonly fix: '' | 'published' | 'none';
  readonly isReleasedOnly: boolean;
}

export const NO_FILTERS: FindingsFilters = { severity: '', fix: '', isReleasedOnly: false };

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
  readonly severities = signal<readonly string[]>([]);
  readonly filters = signal<FindingsFilters>(NO_FILTERS);
  /** What the filtered register counts: undefined until counted, null when it could not be. */
  readonly total = signal<FindingsTotalView | null | undefined>(undefined);
  /** The reads from the first page so far, so an answer to an earlier one is dropped. */
  private timesRead = 0;
  /** The read from the first page whose next page is being read. */
  private readingMoreOf?: number;

  readonly isNarrowed = computed(() => this.clearings().length > 0);

  /** The filters in force, said in words, so a narrowed register never looks whole. */
  readonly statement = computed(() => {
    const { severity, fix, isReleasedOnly } = this.filters();
    const said = [
      severity && $localize`of ${severityFiltered(severity)}:severity: severity`,
      fix === 'published' && $localize`with a fix published`,
      fix === 'none' && $localize`with none published`,
      isReleasedOnly && $localize`released`,
    ].filter(Boolean);
    const narrowing = said.join(', ');
    return said.length === 0
      ? $localize`Showing every advisory found, the most released first.`
      : $localize`Showing advisories ${narrowing}:filters:, the most released first.`;
  });

  /** Each filter in force, with the words of the button that clears it alone. */
  readonly clearings = computed<readonly Clearing[]>(() => {
    const { severity, fix, isReleasedOnly } = this.filters();
    const clearings: (Clearing | false)[] = [
      !!severity && {
        filter: 'severity',
        label: $localize`Clear ${severityFiltered(severity)}:severity: severity`,
      },
      !!fix && {
        filter: 'fix',
        label:
          fix === 'published' ? $localize`Clear fix published` : $localize`Clear none published`,
      },
      isReleasedOnly && { filter: 'isReleasedOnly', label: $localize`Clear released` },
    ];
    return clearings.filter((clearing) => clearing !== false);
  });

  readonly isOffered = computed(
    () => !!this.home.affordances().findings || this.home.isUnreadable(),
  );

  async load(): Promise<void> {
    await Promise.all([this.readFromTheStart(), this.readFreshness()]);
  }

  /** Reads the register again from its first page, through `filters`. */
  async filter(filters: FindingsFilters): Promise<void> {
    this.filters.set(filters);
    this.advisories.set(undefined);
    await this.readFromTheStart();
  }

  /** Drops one filter, keeping the others in force. */
  clear(filter: string): Promise<void> {
    return this.filter({
      ...this.filters(),
      [filter]: NO_FILTERS[filter as keyof FindingsFilters],
    });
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
    this.timesRead += 1;
    const page = await this.read(offered, queryOf(this.filters()));
    if (page) {
      this.newerSet.set(undefined);
      this.advisories.set(page.advisories);
      this.advisorySet.set(page.advisorySet);
      this.refreshedAt.set(page.refreshedAt ?? undefined);
      this.severities.set(page.severities);
      this.more.set(page.next ?? undefined);
      await this.count(page.total);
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
    const asked = this.timesRead;
    if (!offered || this.readingMoreOf === asked) {
      return;
    }
    this.readingMoreOf = asked;
    const page = await this.read(offered);
    if (this.readingMoreOf === asked) {
      this.readingMoreOf = undefined;
    }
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

  private async count(offered: Affordance): Promise<void> {
    const asked = this.timesRead;
    this.total.set(undefined);
    const total = await firstValueFrom(this.server.total(offered)).catch(() => null);
    if (asked === this.timesRead) {
      this.total.set(total);
    }
  }

  /** A page read through `offered`; none when refused, or once the register is read anew. */
  private async read(
    offered: Affordance,
    filters?: FindingsQuery,
  ): Promise<FindingsRegisterView | undefined> {
    const asked = this.timesRead;
    try {
      const page = await firstValueFrom(this.server.register(offered, filters));
      if (asked !== this.timesRead) {
        return undefined;
      }
      this.refusal.set(undefined);
      return page;
    } catch (refusal) {
      if (asked !== this.timesRead) {
        return undefined;
      }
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

const severitiesFiltered = (): Readonly<Record<string, string>> => ({
  low: $localize`:@@severity-filtered.low:low`,
  moderate: $localize`:@@severity-filtered.moderate:moderate`,
  medium: $localize`:@@severity-filtered.medium:medium`,
  high: $localize`:@@severity-filtered.high:high`,
  critical: $localize`:@@severity-filtered.critical:critical`,
});

/** A severity as a statement of the filters says it, mid-sentence; one it does not know, as stated. */
function severityFiltered(severity: string): string {
  return severitiesFiltered()[severity.toLowerCase()] ?? severity;
}

/** The filters in force, as the query the server reads. */
function queryOf({ severity, fix, isReleasedOnly }: FindingsFilters): FindingsQuery {
  return {
    ...(severity && { severity }),
    ...(fix && { fixAvailable: fix === 'published' }),
    ...(isReleasedOnly && { releasedOnly: true }),
  };
}

function keyOf(row: RegisteredAdvisoryView): string {
  return `${row.feed}/${row.advisory}`;
}
