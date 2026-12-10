import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type ArtefactCompositionView = components['schemas']['ArtefactCompositionView'];
type ArtefactVerdictsView = components['schemas']['ArtefactVerdictsView'];
type ArtefactView = components['schemas']['ArtefactView'];
type ArtefactsView = components['schemas']['ArtefactsView'];
type GettingStartedView = components['schemas']['GettingStartedView'];

@Injectable({ providedIn: 'root' })
export class ArtefactsService {
  private readonly http = inject(HttpClient);

  /** A page of the artefacts the caller may read, through a link the server offered. */
  list(offered: Affordance, filters: Record<string, string> = {}): Observable<ArtefactsView> {
    return this.http.get<ArtefactsView>(offered.href, { params: filters });
  }

  /** One artefact, at the address its digest fills the home's template with. */
  read(method: string, href: string): Observable<ArtefactView> {
    return this.http.request<ArtefactView>(method, href);
  }

  /** The verdict a pull from each repository holding the artefact would meet. */
  verdicts(offered: Affordance): Observable<ArtefactVerdictsView> {
    return this.http.request<ArtefactVerdictsView>(offered.method, offered.href);
  }

  /** What the artefact is made of, as far as it could be read. */
  composition(offered: Affordance): Observable<ArtefactCompositionView> {
    return this.http.request<ArtefactCompositionView>(offered.method, offered.href);
  }

  /** Get started, read for where a registry client pushes. */
  gettingStarted(offered: Affordance): Observable<GettingStartedView> {
    return this.http.get<GettingStartedView>(offered.href);
  }
}
