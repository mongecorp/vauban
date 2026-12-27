import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components, operations } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { Session } from '@core/session/session';
import { ecosystemSaid } from '@shared/ecosystem';
import { filtersNotKnown } from '@shared/list-statement';
import { Clearing } from '@shared/no-match';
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
  signed: '',
};

const REGISTRY_PLACEHOLDER = '<registry>';

/** A verdict as the list's statement of its filters says it. */
function verdictFiltered(verdict: string): string {
  const said: Readonly<Record<string, string>> = {
    compliant: $localize`compliant`,
    'non-compliant': $localize`non-compliant`,
    unevaluable: $localize`not evaluated`,
    pending: $localize`pending`,
    'judged-by-image': $localize`judged image by image`,
    attached: $localize`attached to an image`,
  };
  return said[verdict] ?? verdict;
}

/** Each filter the server may refuse, as the page names it. */
const FILTER_NAMES: Readonly<Record<string, string>> = {
  ecosystem: $localize`ecosystem`,
  verdict: $localize`verdict`,
  composition: $localize`composition`,
  signed: $localize`signature`,
};

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`Artefacts cannot be read for now. Try again in a moment.`,
  status: 503,
};

/** The artefacts the caller may read, as read so far, newest push first, under the filters in force. */
@Injectable()
export class AvailableArtefacts {
  private readonly home = inject(ApiHome);
  private readonly session = inject(Session);
  private readonly server = inject(ArtefactsService);

  readonly artefacts = signal<ListedArtefactView[] | undefined>(undefined);
  readonly more = signal<Affordance | undefined>(undefined);
  /** How many artefacts not judged yet the pages shown passed over, under a verdict filter. */
  readonly pendingLeftOut = signal(0);
  readonly refusal = signal<Problem | undefined>(undefined);
  readonly isServed = signal(true);
  readonly filters = signal<ArtefactFilters>(NO_FILTERS, { equal: isSameFilters });
  private readonly registry = signal(REGISTRY_PLACEHOLDER);
  private timesFiltered = 0;
  /** The filters the server last answered for; none before its first answer. */
  private readonly answered = signal<ArtefactFilters | undefined>(undefined);

  /** The filters the address asks for and the list does not have, as the server refused them. */
  readonly notKnown = computed(() =>
    filtersNotKnown(this.refusal(), FILTER_NAMES, this.answered() ?? NO_FILTERS),
  );

  readonly isNarrowed = computed(() => Object.values(this.filters()).some((value) => value !== ''));

  /** The filters the list shows, said in words once the server answers, so a narrowed list never looks whole. */
  readonly statement = computed(() => {
    const filters = this.answered();
    if (!filters) {
      return '';
    }
    const said = [
      filters.q && $localize`matching “${filters.q}:query:”`,
      filters.repository && $localize`in ${filters.repository}:repository:`,
      filters.ecosystem && $localize`from ${ecosystemSaid(filters.ecosystem)}:ecosystem:`,
      filters.verdict && verdictFiltered(filters.verdict),
      filters.composition && $localize`of undetermined composition`,
      filters.signed && $localize`with a signature that verifies`,
    ].filter(Boolean);
    const narrowing = said.join(', ');
    return said.length === 0
      ? $localize`Showing every artefact you may read, newest push first.`
      : $localize`Showing artefacts ${narrowing}:filters:, newest push first.`;
  });

  /** Each filter in force, with the words of the button that clears it alone. */
  readonly clearings = computed<readonly Clearing[]>(() => {
    const filters = this.filters();
    const clearings: (Clearing | false)[] = [
      !!filters.q && { filter: 'q', label: $localize`Clear “${filters.q}:query:”` },
      !!filters.repository && {
        filter: 'repository',
        label: $localize`Clear ${filters.repository}:repository:`,
      },
      !!filters.ecosystem && {
        filter: 'ecosystem',
        label: $localize`Clear ${ecosystemSaid(filters.ecosystem)}:ecosystem:`,
      },
      !!filters.verdict && {
        filter: 'verdict',
        label: $localize`Clear ${verdictFiltered(filters.verdict)}:verdict:`,
      },
      !!filters.composition && {
        filter: 'composition',
        label: $localize`Clear undetermined composition`,
      },
      !!filters.signed && {
        filter: 'signed',
        label: $localize`Clear “with a signature that verifies”`,
      },
    ];
    return clearings.filter((clearing) => clearing !== false);
  });

  /** Whether the server offers Get started, whose steps include pushing a first image. */
  readonly isPushOffered = computed(() => Boolean(this.home.affordances().gettingStarted));
  /** Whether the session offers tokens, which Get set up mints and shows each client's login for. */
  readonly isGetSetUpOffered = computed(() => {
    const state = this.session.state();
    return state.status === 'authenticated' && Boolean(state.view.affordances.tokens);
  });
  readonly login = computed(() => `docker login ${this.registry()}`);
  readonly push = computed(() => `docker push ${this.registry()}/<repository>:<tag>`);

  /** Reads the list narrowed to `chosen`, the filters the address names. */
  async load(chosen: ArtefactFilters = NO_FILTERS): Promise<void> {
    this.filters.set(chosen);
    const asked = this.timesFiltered;
    if (!this.home.isRead()) {
      await this.home.load();
    }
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
    this.artefacts.set(undefined);
    this.pendingLeftOut.set(0);
    await this.read(offered, chosen(filters));
  }

  /** Narrows to the artefacts not judged yet, keeping the other filters in force. */
  narrowToPending(): Promise<void> {
    return this.filter({ ...this.filters(), verdict: 'pending' });
  }

  /** Drops one filter, keeping the others in force. */
  clear(filter: string): Promise<void> {
    return this.filter({ ...this.filters(), [filter]: '' });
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
      this.answered.set(this.filters());
      this.refusal.set(undefined);
      this.artefacts.update((shown) => [...(shown ?? []), ...page.artefacts]);
      this.more.set(page.next ?? undefined);
      this.pendingLeftOut.update((left) => left + (page.pendingLeftOut ?? 0));
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      this.answered.set(this.filters());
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

function isSameFilters(one: ArtefactFilters, other: ArtefactFilters): boolean {
  return Object.keys(NO_FILTERS).every(
    (key) => one[key as keyof ArtefactFilters] === other[key as keyof ArtefactFilters],
  );
}
