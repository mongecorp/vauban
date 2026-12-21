import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { ParamMap } from '@angular/router';
import { components, operations } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { Clearing } from '@shared/no-match';
import { firstValueFrom } from 'rxjs';
import { AuditService } from './audit.service';
import { outcomeFiltered } from './outcomes';

type Affordance = components['schemas']['Affordance'];
type AuditRecordView = components['schemas']['AuditRecordView'];
type Problem = components['schemas']['Problem'];

type AuditQuery = NonNullable<operations['read_audit_records']['parameters']['query']>;

/** What narrows the record, as the person chose it; an empty value narrows nothing. */
export type AuditFilters = Readonly<Record<Exclude<keyof AuditQuery, 'after'>, string>>;

type Narrowing = Record<keyof AuditFilters, string>;

export const NO_FILTERS: AuditFilters = {
  actor: '',
  action: '',
  outcome: '',
  target: '',
  from: '',
  to: '',
};

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`The audit record is unavailable for now. Try again in a moment.`,
  status: 503,
};

/** The audit record as read so far, newest first, under the filters in force. */
@Injectable()
export class AuditRecords {
  private readonly home = inject(ApiHome);
  private readonly server = inject(AuditService);

  readonly records = signal<AuditRecordView[] | undefined>(undefined);
  readonly older = signal<Affordance | undefined>(undefined);
  readonly export = signal<Affordance | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  readonly isServed = signal(true);
  readonly filters = signal<AuditFilters>(NO_FILTERS, { equal: isSameFilters });
  private timesFiltered = 0;

  /** The filters in force, said in words, so a narrowed record never looks whole. */
  readonly statement = computed(() => {
    const filters = this.filters();
    const said = [
      filters.actor && $localize`by ${filters.actor}:actor:`,
      filters.action && $localize`action ${filters.action}:action:`,
      filters.outcome && outcomeFiltered(filters.outcome),
      filters.target && $localize`on ${filters.target}:target:`,
      filters.from && $localize`from ${filters.from}:from:`,
      filters.to && $localize`before ${filters.to}:to:`,
    ].filter(Boolean);
    const narrowing = said.join(', ');
    return said.length === 0
      ? $localize`Showing every record, newest first.`
      : $localize`Showing records ${narrowing}:filters:, newest first.`;
  });

  /** Each filter in force, with the words of the button that clears it alone. */
  readonly clearings = computed<readonly Clearing[]>(() => {
    const filters = this.filters();
    const clearings: (Clearing | false)[] = [
      !!filters.actor && { filter: 'actor', label: $localize`Clear ${filters.actor}:actor:` },
      !!filters.action && { filter: 'action', label: $localize`Clear ${filters.action}:action:` },
      !!filters.outcome && {
        filter: 'outcome',
        label: $localize`Clear ${outcomeFiltered(filters.outcome)}:outcome:`,
      },
      !!filters.target && { filter: 'target', label: $localize`Clear ${filters.target}:target:` },
      !!filters.from && { filter: 'from', label: $localize`Clear from ${filters.from}:from:` },
      !!filters.to && { filter: 'to', label: $localize`Clear before ${filters.to}:to:` },
    ];
    return clearings.filter((clearing) => clearing !== false);
  });

  /** Reads the record narrowed to the filters a link carries, each one this record knows. */
  async load(asked: ParamMap): Promise<void> {
    const filters: Narrowing = { ...NO_FILTERS };
    for (const name of Object.keys(NO_FILTERS) as (keyof AuditFilters)[]) {
      filters[name] = asked.get(name) ?? '';
    }
    this.filters.set(filters);
    const filteredBefore = this.timesFiltered;
    if (!this.home.isRead()) {
      await this.home.load();
    }
    if (this.timesFiltered !== filteredBefore) {
      return;
    }
    await this.filter(filters);
  }

  async filter(filters: AuditFilters): Promise<void> {
    const offered = this.home.affordances().audit;
    if (!offered && this.home.isUnreadable()) {
      this.refusal.set(UNAVAILABLE);
      return;
    }
    if (!offered) {
      this.isServed.set(false);
      return;
    }
    this.timesFiltered += 1;
    this.filters.set(filters);
    this.records.set(undefined);
    await this.read(offered, chosen(filters));
  }

  /** Drops one filter, keeping the others in force. */
  clear(filter: string): Promise<void> {
    return this.filter({ ...this.filters(), [filter]: '' });
  }

  async showOlder(): Promise<void> {
    const offered = this.older();
    if (offered) {
      await this.read(offered);
    }
  }

  private async read(offered: Affordance, filters?: Partial<AuditFilters>): Promise<void> {
    const asked = this.timesFiltered;
    try {
      const page = await firstValueFrom(this.server.read(offered, filters));
      if (asked !== this.timesFiltered) {
        return;
      }
      this.refusal.set(undefined);
      this.records.update((shown) => [...(shown ?? []), ...page.records]);
      this.older.set(page.next ?? undefined);
      this.export.set(page.export);
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      this.refusal.set(problem?.detail ? problem : UNAVAILABLE);
    }
  }
}

/** The filters with a value, as the query the server reads; a date is the start of its day, UTC. */
function chosen(filters: AuditFilters): Partial<AuditFilters> {
  return Object.fromEntries(
    Object.entries(filters)
      .filter(([, value]) => value !== '')
      .map(([name, value]) => [name, isDay(name) ? `${value}T00:00:00Z` : value]),
  );
}

function isDay(name: string): boolean {
  return name === 'from' || name === 'to';
}

function isSameFilters(one: AuditFilters, other: AuditFilters): boolean {
  return Object.keys(NO_FILTERS).every(
    (key) => one[key as keyof AuditFilters] === other[key as keyof AuditFilters],
  );
}
