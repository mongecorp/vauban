import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type CacheSignalsView = components['schemas']['CacheSignalsView'];

@Injectable({ providedIn: 'root' })
export class StorageAndCacheService {
  private readonly http = inject(HttpClient);

  cacheSignals(offered: Affordance): Observable<CacheSignalsView> {
    return this.http.request<CacheSignalsView>(offered.method, offered.href);
  }
}
