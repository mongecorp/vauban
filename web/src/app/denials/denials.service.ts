import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type ConsequenceView = components['schemas']['ConsequenceView'];
type ConsiderWaiver = components['schemas']['ConsiderWaiver'];
type DenialView = components['schemas']['DenialView'];
type GrantWaiver = components['schemas']['GrantWaiver'];
type WaiveAffordance = components['schemas']['WaiveAffordance'];

@Injectable({ providedIn: 'root' })
export class DenialsService {
  private readonly http = inject(HttpClient);

  read(method: string, href: string): Observable<DenialView> {
    return this.http.request<DenialView>(method, href);
  }

  consider(offered: Affordance, waiver: ConsiderWaiver): Observable<ConsequenceView> {
    return this.http.request<ConsequenceView>(offered.method, offered.href, { body: waiver });
  }

  waive(offered: WaiveAffordance, waiver: GrantWaiver): Observable<unknown> {
    return this.http.request(offered.method, offered.href, { body: waiver });
  }
}
