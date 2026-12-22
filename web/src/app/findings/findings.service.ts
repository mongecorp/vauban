import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components, operations } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type AffectedView = components['schemas']['AffectedView'];
type FindingsRegisterView = components['schemas']['FindingsRegisterView'];
type FindingsTotalView = components['schemas']['FindingsTotalView'];
type OverviewView = components['schemas']['OverviewView'];

/** The filters the register is read through, as the query the server reads. */
export type FindingsQuery = NonNullable<operations['read_findings_total']['parameters']['query']>;

@Injectable({ providedIn: 'root' })
export class FindingsService {
  private readonly http = inject(HttpClient);

  /** A page of the findings register, through a link the server offered. */
  register(offered: Affordance, filters: FindingsQuery = {}): Observable<FindingsRegisterView> {
    return this.http.request<FindingsRegisterView>(offered.method, offered.href, {
      params: { ...filters },
    });
  }

  /** What the register counts across every page, through the link a page offered. */
  total(offered: Affordance): Observable<FindingsTotalView> {
    return this.http.request<FindingsTotalView>(offered.method, offered.href);
  }

  /** What an advisory affects, artefact by artefact, through a link the server offered. */
  affected(offered: Affordance): Observable<AffectedView> {
    return this.http.request<AffectedView>(offered.method, offered.href);
  }

  /** How the platform is working, through the overview the home offers. */
  overview(offered: Affordance): Observable<OverviewView> {
    return this.http.request<OverviewView>(offered.method, offered.href);
  }
}
