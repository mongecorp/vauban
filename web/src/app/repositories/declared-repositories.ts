import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { RepositoriesService, RepositoryFilter } from './repositories.service';
import { ecosystemSaid } from '@shared/ecosystem';
import { filtersNotKnown } from '@shared/list-statement';
import { ofKind } from './words';

type Problem = components['schemas']['Problem'];
type RepositorySummaryView = components['schemas']['RepositorySummaryView'];

/** Each filter the server may refuse, as the page names it. */
const FILTER_NAMES: Readonly<Record<string, string>> = {
  kind: $localize`kind`,
  ecosystem: $localize`ecosystem`,
  enforcement: $localize`enforcement`,
};

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`The repositories are unavailable for now. Try again in a moment.`,
  status: 503,
};

/** The declared repositories the caller may read, narrowed as the server filters them. */
@Injectable()
export class DeclaredRepositories {
  private readonly server = inject(RepositoriesService);
  private readonly home = inject(ApiHome);

  readonly isServed = computed(
    () => this.home.affordances().repositories != null || this.home.isUnreadable(),
  );
  readonly repositories = signal<RepositorySummaryView[] | undefined>(undefined);
  readonly filter = signal<RepositoryFilter>({});
  readonly refusal = signal<Problem | undefined>(undefined);
  /** The filters the server last answered for; none before its first answer. */
  private readonly answered = signal<RepositoryFilter | undefined>(undefined);

  /** The filters the address asks for and the list does not have, as the server refused them. */
  readonly notKnown = computed(() =>
    filtersNotKnown(this.refusal(), FILTER_NAMES, { ...this.answered() }),
  );

  /** The list as it is without a filter. */
  readonly isUnfiltered = computed(() => !Object.values(this.answered() ?? {}).some(Boolean));

  readonly isReading = computed(() => !this.repositories() && !this.refusal());

  /** The filters the list shows, said in words once the server answers, so a narrowed list never looks whole. */
  readonly statement = computed(() => {
    const filter = this.answered();
    if (!filter) {
      return '';
    }
    const said = [
      filter.prefix && $localize`whose name starts with “${filter.prefix}:prefix:”`,
      filter.kind && ofKind(filter.kind),
      filter.ecosystem && $localize`for ${ecosystemSaid(filter.ecosystem)}:ecosystem:`,
      filter.enforcement === 'enabled' && $localize`enforced`,
      filter.enforcement === 'disabled' && $localize`not enforced`,
    ].filter(Boolean);
    const narrowing = said.join(', ');
    return said.length === 0
      ? $localize`Showing every repository you may read.`
      : $localize`Showing repositories ${narrowing}:filters:.`;
  });

  /** Reads the list narrowed to `chosen`, the filters the address names. */
  load(chosen: RepositoryFilter = {}): Promise<void> {
    return this.narrow(chosen);
  }

  /** Drops one filter, keeping the others in force. */
  clear(filter: string): Promise<void> {
    return this.narrow({ [filter]: undefined });
  }

  async narrow(change: RepositoryFilter): Promise<void> {
    this.filter.update((filter) => ({ ...filter, ...change }));
    const asked = this.filter();
    const read = await listed(this.server, this.home, asked);
    this.answered.set(asked);
    if ('problem' in read) {
      this.refusal.set(read.problem);
      return;
    }
    this.refusal.set(undefined);
    this.repositories.set(read.repositories);
  }
}

/** The repositories the home leads to under a filter, or why they could not be read. */
export async function listed(
  server: RepositoriesService,
  home: ApiHome,
  filter: RepositoryFilter,
): Promise<{ readonly repositories: RepositorySummaryView[] } | { readonly problem: Problem }> {
  const offered = home.affordances().repositories;
  if (!offered && home.isUnreadable()) {
    return { problem: UNAVAILABLE };
  }
  if (!offered) {
    return { repositories: [] };
  }
  try {
    return await firstValueFrom(server.list(offered, filter));
  } catch (refusal) {
    return { problem: problemOf(refusal) };
  }
}

/** The problem a refusal carries, or a neutral one when it carries none. */
export function problemOf(refusal: unknown): Problem {
  const problem = refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
  return problem?.detail ? problem : UNAVAILABLE;
}
