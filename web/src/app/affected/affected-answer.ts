import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { PutOffLayers } from '@core/put-off-layers/put-off-layers';
import { expanded } from '@core/api-home/uri-template';
import { firstValueFrom } from 'rxjs';
import { AffectedService } from './affected.service';

type Affordance = components['schemas']['Affordance'];
type AffectedView = components['schemas']['AffectedView'];
type AffectedArtefactView = components['schemas']['AffectedArtefactView'];
type UndeterminedArtefactView = components['schemas']['UndeterminedArtefactView'];
type OverviewDegradation = components['schemas']['OverviewDegradation'];
type Problem = components['schemas']['Problem'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`What the advisory affects cannot be read for now. Try again in a moment.`,
  status: 503,
};

const causes = (): Readonly<Record<string, string>> => ({
  'not-analysed': $localize`:@@cause.not-analysed:Not yet analysed`,
  'partial-composition': $localize`:@@cause.partial-composition:Partial composition`,
  'no-package-database': $localize`:@@cause.no-package-database:No package database`,
  'unreadable-database': $localize`:@@cause.unreadable-database:Package database unreadable`,
  'unsupported-database': $localize`:@@cause.unsupported-database:Package database not supported`,
  'limit-crossed': $localize`:@@cause.limit-crossed:Extraction limit crossed`,
  'escapes-root': $localize`:@@cause.escapes-root:A path escapes the image root`,
  'unreadable-layer': $localize`:@@cause.unreadable-layer:A layer is unreadable`,
  'unreadable-manifest': $localize`:@@cause.unreadable-manifest:Its manifest is unreadable`,
});

/** Why an artefact is undetermined, in words. */
export function causeSaid(cause: string): string {
  return causes()[cause] ?? cause;
}

/** What an advisory affects, as read so far: the affected and the undetermined grow a page at a time. */
@Injectable()
export class AffectedAnswer {
  private readonly server = inject(AffectedService);
  private readonly home = inject(ApiHome);
  private readonly putOff = inject(PutOffLayers);

  readonly answer = signal<AffectedView | undefined>(undefined);
  readonly affected = signal<AffectedArtefactView[]>([]);
  readonly undetermined = signal<UndeterminedArtefactView[]>([]);
  readonly moreAffected = signal<Affordance | undefined>(undefined);
  readonly moreUndetermined = signal<Affordance | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  readonly isOffered = computed(() => !!this.home.affordances().affected);
  /** The advisory feeds, while they are stale: the answer is only as fresh as they are. */
  readonly staleFeeds = signal<readonly OverviewDegradation[]>([]);

  async load(id: string): Promise<void> {
    const template = this.home.affordances().affected;
    if (!template) {
      if (this.home.isUnreadable()) {
        this.refusal.set(UNAVAILABLE);
      }
      return;
    }
    void this.readFreshness();
    const answer = await this.read(template.method, expanded(template.href, { id }));
    if (answer) {
      this.answer.set(answer);
      this.affected.set(answer.affected.artefacts);
      this.undetermined.set(answer.undetermined.artefacts);
      this.moreAffected.set(answer.affected.links.next ?? undefined);
      this.moreUndetermined.set(answer.undetermined.links.next ?? undefined);
    }
  }

  private async readFreshness(): Promise<void> {
    const offered = this.home.affordances().overview;
    if (!offered) {
      return;
    }
    try {
      const overview = await firstValueFrom(this.server.overview(offered.method, offered.href));
      const degraded = overview.health.degraded;
      this.putOff.keepOnly(degraded.map((each) => each.layer));
      this.staleFeeds.set(degraded.filter((each) => each.layer === 'advisoryFeeds'));
    } catch {
      this.staleFeeds.set([]);
    }
  }

  async showMoreAffected(): Promise<void> {
    const offered = this.moreAffected();
    const answer = offered && (await this.read(offered.method, offered.href));
    if (answer) {
      this.affected.update((read) => [...read, ...answer.affected.artefacts]);
      this.moreAffected.set(answer.affected.links.next ?? undefined);
    }
  }

  async showMoreUndetermined(): Promise<void> {
    const offered = this.moreUndetermined();
    const answer = offered && (await this.read(offered.method, offered.href));
    if (answer) {
      this.undetermined.update((read) => [...read, ...answer.undetermined.artefacts]);
      this.moreUndetermined.set(answer.undetermined.links.next ?? undefined);
    }
  }

  private async read(method: string, href: string): Promise<AffectedView | undefined> {
    try {
      return await firstValueFrom(this.server.affected(method, href));
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      this.refusal.set(problem?.detail ? problem : UNAVAILABLE);
      return undefined;
    }
  }
}
