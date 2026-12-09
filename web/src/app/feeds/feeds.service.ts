import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];

@Injectable({ providedIn: 'root' })
export class FeedsService {
  private readonly http = inject(HttpClient);

  read<T>(offered: Affordance): Observable<T> {
    return this.http.request<T>(offered.method, offered.href);
  }
}
