import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type ArtefactCompositionView = components['schemas']['ArtefactCompositionView'];
type ArtefactFindingsView = components['schemas']['ArtefactFindingsView'];
type ArtefactWaiversView = components['schemas']['ArtefactWaiversView'];
type ArtefactSignaturesView = components['schemas']['ArtefactSignaturesView'];
type ArtefactProvenanceView = components['schemas']['ArtefactProvenanceView'];
type PromoteAffordance = components['schemas']['PromoteAffordance'];
type PromotedView = components['schemas']['PromotedView'];
type PromotionPreviewView = components['schemas']['PromotionPreviewView'];
type PromotionTargetsView = components['schemas']['PromotionTargetsView'];
type ArtefactVerdictsView = components['schemas']['ArtefactVerdictsView'];
type ArtefactView = components['schemas']['ArtefactView'];
type ArtefactsView = components['schemas']['ArtefactsView'];
type IndexedImagesView = components['schemas']['IndexedImagesView'];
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

  /** Each advisory that affects the artefact. */
  findings(offered: Affordance): Observable<ArtefactFindingsView> {
    return this.http.request<ArtefactFindingsView>(offered.method, offered.href);
  }

  /** Each waiver that covers the artefact, by the repository that granted it. */
  waivers(offered: Affordance): Observable<ArtefactWaiversView> {
    return this.http.request<ArtefactWaiversView>(offered.method, offered.href);
  }

  /** The provenance attached to the artefact, and whether each verifies. */
  provenance(offered: Affordance): Observable<ArtefactProvenanceView> {
    return this.http.request<ArtefactProvenanceView>(offered.method, offered.href);
  }

  /** The signatures attached to the artefact, and whether each verifies. */
  signatures(offered: Affordance): Observable<ArtefactSignaturesView> {
    return this.http.request<ArtefactSignaturesView>(offered.method, offered.href);
  }

  /** The images a multi-arch image lists, and where each is held. */
  images(offered: Affordance): Observable<IndexedImagesView> {
    return this.http.request<IndexedImagesView>(offered.method, offered.href);
  }

  /** Where the artefact could be promoted from one repository. */
  promotionTargets(offered: Affordance): Observable<PromotionTargetsView> {
    return this.http.request<PromotionTargetsView>(offered.method, offered.href);
  }

  /** What policy would decide now of one promotion; never a refusal recorded. */
  promotionPreview(offered: Affordance): Observable<PromotionPreviewView> {
    return this.http.request<PromotionPreviewView>(offered.method, offered.href);
  }

  /** Promotes the artefact the offer prefills, under `tag` in its target. */
  promote(offered: PromoteAffordance, tag: string): Observable<PromotedView> {
    return this.http.request<PromotedView>(offered.method, offered.href, {
      body: { ...offered.prefill, tag },
    });
  }

  /** Get started, read for where a registry client pushes. */
  gettingStarted(offered: Affordance): Observable<GettingStartedView> {
    return this.http.get<GettingStartedView>(offered.href);
  }
}
