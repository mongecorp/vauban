import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];

@Injectable({ providedIn: 'root' })
export class ServiceAccountsService {
  private readonly http = inject(HttpClient);

  /** A transition the server offered on the install's service accounts. */
  follow<T>(offered: Affordance, body?: object): Observable<T> {
    return this.http.request<T>(offered.method, offered.href, { body });
  }
}
