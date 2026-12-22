import { HttpErrorResponse } from '@angular/common/http';
import { inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { firstValueFrom } from 'rxjs';
import { FindingsService } from '../findings.service';

type Affordance = components['schemas']['Affordance'];
type AffectedArtefactView = components['schemas']['AffectedArtefactView'];
type Problem = components['schemas']['Problem'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`What it affects cannot be read for now. Try again in a moment.`,
  status: 503,
};

/** The artefacts one advisory affects, as read so far, released first. */
@Injectable()
export class AffectedArtefactsReading {
  private readonly server = inject(FindingsService);

  readonly artefacts = signal<AffectedArtefactView[] | undefined>(undefined);
  readonly more = signal<Affordance | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  private isReadingMore = false;

  async read(offered: Affordance): Promise<void> {
    try {
      const affected = (await firstValueFrom(this.server.affected(offered))).affected;
      this.refusal.set(undefined);
      this.artefacts.update((shown) => [...(shown ?? []), ...affected.artefacts]);
      this.more.set(affected.links.next ?? undefined);
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      this.refusal.set(problem?.detail ? problem : UNAVAILABLE);
    }
  }

  async showMore(): Promise<void> {
    const offered = this.more();
    if (!offered || this.isReadingMore) {
      return;
    }
    this.isReadingMore = true;
    await this.read(offered);
    this.isReadingMore = false;
  }
}
