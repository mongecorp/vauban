import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type EnforcementImpactView = components['schemas']['EnforcementImpactView'];
type InheritedRulesView = components['schemas']['InheritedRulesView'];
type RepositoriesView = components['schemas']['RepositoriesView'];
type RepositoryTrustView = components['schemas']['RepositoryTrustView'];
type RepositoryView = components['schemas']['RepositoryView'];

/** The list's filters, as the server names them; an absent one does not narrow. */
export interface RepositoryFilter {
  readonly kind?: string;
  readonly ecosystem?: string;
  readonly enforcement?: string;
  readonly prefix?: string;
}

@Injectable({ providedIn: 'root' })
export class RepositoriesService {
  private readonly http = inject(HttpClient);

  list(offered: Affordance, filter: RepositoryFilter): Observable<RepositoriesView> {
    const params = Object.fromEntries(Object.entries(filter).filter(([, value]) => value));
    return this.http.request<RepositoriesView>(offered.method, offered.href, { params });
  }

  read(offered: Affordance): Observable<RepositoryView> {
    return this.http.request<RepositoryView>(offered.method, offered.href);
  }

  previewEnforcement(offered: Affordance): Observable<EnforcementImpactView> {
    return this.http.request<EnforcementImpactView>(offered.method, offered.href);
  }

  enableEnforcement(offered: Affordance): Observable<void> {
    return this.http.request<void>(offered.method, offered.href);
  }

  disableEnforcement(offered: Affordance): Observable<void> {
    return this.http.request<void>(offered.method, offered.href);
  }

  inheritedRules(offered: Affordance): Observable<InheritedRulesView> {
    return this.http.request<InheritedRulesView>(offered.method, offered.href);
  }

  trust(method: string, href: string): Observable<RepositoryTrustView> {
    return this.http.request<RepositoryTrustView>(method, href);
  }
}
