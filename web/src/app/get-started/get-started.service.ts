import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type GettingStartedView = components['schemas']['GettingStartedView'];

@Injectable({ providedIn: 'root' })
export class GetStartedService {
  private readonly http = inject(HttpClient);

  read(offered: Affordance): Observable<GettingStartedView> {
    return this.http.request<GettingStartedView>(offered.method, offered.href);
  }
}
