import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type AffectedView = components['schemas']['AffectedView'];
type FindingsRegisterView = components['schemas']['FindingsRegisterView'];
type OverviewView = components['schemas']['OverviewView'];

@Injectable({ providedIn: 'root' })
export class FindingsService {
  private readonly http = inject(HttpClient);

  /** A page of the findings register, through a link the server offered. */
  register(offered: Affordance): Observable<FindingsRegisterView> {
    return this.http.request<FindingsRegisterView>(offered.method, offered.href);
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
