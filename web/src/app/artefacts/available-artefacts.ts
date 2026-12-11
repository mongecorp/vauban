import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components, operations } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { ArtefactsService } from './artefacts.service';

type Affordance = components['schemas']['Affordance'];
type ListedArtefactView = components['schemas']['ListedArtefactView'];
type Problem = components['schemas']['Problem'];

type ArtefactsQuery = NonNullable<operations['list_artefacts']['parameters']['query']>;

/** What narrows the list, as the person chose it; an empty value narrows nothing. */
export type ArtefactFilters = Readonly<Record<Exclude<keyof ArtefactsQuery, 'after'>, string>>;

export const NO_FILTERS: ArtefactFilters = {
  q: '',
  repository: '',
  ecosystem: '',
  verdict: '',
  composition: '',
};

const REGISTRY_PLACEHOLDER = '<registry>';

/** A verdict as the list's statement of its filters says it. */
function verdictFiltered(verdict: string): string {
  const said: Readonly<Record<string, string>> = {
    compliant: $localize`compliant`,
    'non-compliant': $localize`non-compliant`,
    unevaluable: $localize`not evaluated`,
    pending: $localize`pending`,
  };
  return said[verdict] ?? verdict;
}

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`Artefacts cannot be read for now. Try again in a moment.`,
  status: 503,
};

/** The artefacts the caller may read, as read so far, newest push first, under the filters in force. */
@Injectable()
export class AvailableArtefacts {
  private readonly home = inject(ApiHome);
  private readonly server = inject(ArtefactsService);

  readonly artefacts = signal<ListedArtefactView[] | undefined>(undefined);
  readonly more = signal<Affordance | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  readonly isServed = signal(true);
  readonly filters = signal<ArtefactFilters>(NO_FILTERS);
  private readonly registry = signal(REGISTRY_PLACEHOLDER);
  private timesFiltered = 0;

  readonly isNarrowed = computed(() => Object.values(this.filters()).some((value) => value !== ''));

  /** The filters in force, said in words, so a narrowed list never looks whole. */
  readonly statement = computed(() => {
    const filters = this.filters();
    const said = [
      filters.q && $localize`matching “${filters.q}:query:”`,
      filters.repository && $localize`in ${filters.repository}:repository:`,
      filters.ecosystem && filters.ecosystem.toUpperCase(),
      filters.verdict && verdictFiltered(filters.verdict),
      filters.composition && $localize`of undetermined composition`,
    ].filter(Boolean);
    const narrowing = said.join(', ');
    return said.length === 0
      ? $localize`Showing every artefact you may read, newest push first.`
      : $localize`Showing artefacts ${narrowing}:filters:, newest push first.`;
  });

  readonly login = computed(() => `docker login ${this.registry()}`);
  readonly push = computed(() => `docker push ${this.registry()}/<repository>/<image>:<tag>`);

  /** Reads the list narrowed to `chosen`, the filters the address names. */
  async load(chosen: ArtefactFilters = NO_FILTERS): Promise<void> {
    this.filters.set(chosen);
    const asked = this.timesFiltered;
    await this.home.load();
    if (this.timesFiltered !== asked) {
      return;
    }
    await this.filter(chosen);
    if (this.artefacts()?.length === 0 && !this.more()) {
      await this.readRegistry();
    }
  }

  async filter(filters: ArtefactFilters): Promise<void> {
    const offered = this.home.affordances().artefacts;
    if (!offered) {
      this.isServed.set(false);
      return;
    }
    this.timesFiltered += 1;
    this.filters.set(filters);
    this.artefacts.set(undefined);
    await this.read(offered, chosen(filters));
  }

  async showMore(): Promise<void> {
    const offered = this.more();
    if (offered) {
      await this.read(offered);
    }
  }

  private async read(offered: Affordance, filters?: Partial<ArtefactFilters>): Promise<void> {
    const asked = this.timesFiltered;
    try {
      const page = await firstValueFrom(this.server.list(offered, filters));
      if (asked !== this.timesFiltered) {
        return;
      }
      this.refusal.set(undefined);
      this.artefacts.update((shown) => [...(shown ?? []), ...page.artefacts]);
      this.more.set(page.next ?? undefined);
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      this.refusal.set(problem?.detail ? problem : UNAVAILABLE);
    }
  }

  private async readRegistry(): Promise<void> {
    const offered = this.home.affordances().gettingStarted;
    if (!offered) {
      return;
    }
    try {
      const view = await firstValueFrom(this.server.gettingStarted(offered));
      this.registry.set(view.registry ?? REGISTRY_PLACEHOLDER);
    } catch {
      return;
    }
  }
}

/** The filters with a value, as the query the server reads. */
function chosen(filters: ArtefactFilters): Partial<ArtefactFilters> {
  return Object.fromEntries(Object.entries(filters).filter(([, value]) => value !== ''));
}
