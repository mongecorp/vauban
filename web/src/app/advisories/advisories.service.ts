import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components, operations } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type KnownAdvisoriesTotalView = components['schemas']['KnownAdvisoriesTotalView'];
type KnownAdvisoriesView = components['schemas']['KnownAdvisoriesView'];

/** The filters the advisories are read through, as the query the server reads. */
export type AdvisoriesQuery = NonNullable<
  operations['read_known_advisories_total']['parameters']['query']
>;

@Injectable({ providedIn: 'root' })
export class AdvisoriesService {
  private readonly http = inject(HttpClient);

  /** A page of the advisories kept, through a link the server offered. */
  page(offered: Affordance, filters: AdvisoriesQuery = {}): Observable<KnownAdvisoriesView> {
    return this.http.request<KnownAdvisoriesView>(offered.method, offered.href, {
      params: { ...filters },
    });
  }

  /** How many advisories there are across every page, through the link a page offered. */
  total(offered: Affordance): Observable<KnownAdvisoriesTotalView> {
    return this.http.request<KnownAdvisoriesTotalView>(offered.method, offered.href);
  }
}
