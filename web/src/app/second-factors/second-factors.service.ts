import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];

@Injectable({ providedIn: 'root' })
export class SecondFactorsService {
  private readonly http = inject(HttpClient);

  /** A transition the server offered on the caller's second factors. */
  follow<T>(offered: Affordance, body?: object): Observable<T> {
    return this.http.request<T>(offered.method, offered.href, { body });
  }
}
