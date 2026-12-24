import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type AdvisoryFeedsView = components['schemas']['AdvisoryFeedsView'];
type AdvisorySetChangesView = components['schemas']['AdvisorySetChangesView'];

@Injectable({ providedIn: 'root' })
export class AdvisorySetService {
  private readonly http = inject(HttpClient);

  /** What one advisory set changed, at the address its version fills the home's template with. */
  changes(method: string, href: string): Observable<AdvisorySetChangesView> {
    return this.http.request<AdvisorySetChangesView>(method, href);
  }

  /** The feeds the install syncs, and when each one's advisories are from. */
  feeds(offered: Affordance): Observable<AdvisoryFeedsView> {
    return this.http.request<AdvisoryFeedsView>(offered.method, offered.href);
  }
}
