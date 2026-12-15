import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type AffectedView = components['schemas']['AffectedView'];
type OverviewView = components['schemas']['OverviewView'];

@Injectable({ providedIn: 'root' })
export class AffectedService {
  private readonly http = inject(HttpClient);

  /** What an advisory affects, at an address the home's template or a `next` link gives. */
  affected(method: string, href: string): Observable<AffectedView> {
    return this.http.request<AffectedView>(method, href);
  }

  /** How the platform is working, through the overview the home offers. */
  overview(method: string, href: string): Observable<OverviewView> {
    return this.http.request<OverviewView>(method, href);
  }
}
