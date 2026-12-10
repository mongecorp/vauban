import { HttpErrorResponse } from '@angular/common/http';
import { inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { expanded } from '@core/api-home/uri-template';
import { firstValueFrom } from 'rxjs';
import { ArtefactsService } from './artefacts.service';

type ArtefactView = components['schemas']['ArtefactView'];
type Problem = components['schemas']['Problem'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: 'The artefact cannot be read for now. Try again in a moment.',
  status: 503,
};

/** One artefact, by its digest, and where it is held. */
@Injectable()
export class ArtefactPage {
  private readonly server = inject(ArtefactsService);
  private readonly home = inject(ApiHome);

  readonly artefact = signal<ArtefactView | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);

  /** Reads the artefact at the address the home's template gives for `digest`. */
  async load(digest: string): Promise<void> {
    const template = this.home.affordances().artefact;
    if (!template) {
      return;
    }
    try {
      const href = expanded(template.href, { digest });
      this.artefact.set(await firstValueFrom(this.server.read(template.method, href)));
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
    }
  }
}

function problemOf(refusal: unknown): Problem {
  const problem = refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
  return problem?.detail ? problem : UNAVAILABLE;
}
