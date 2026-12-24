import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];

@Injectable({ providedIn: 'root' })
export class PrincipalsService {
  private readonly http = inject(HttpClient);

  /** A transition the server offered on the install's principals, narrowed by `params`. */
  follow<T>(offered: Affordance, body?: object, params?: Record<string, string>): Observable<T> {
    return this.http.request<T>(offered.method, offered.href, { body, params });
  }
}
