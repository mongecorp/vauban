import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type ApiHomeView = components['schemas']['ApiHome'];

@Injectable({ providedIn: 'root' })
export class ApiHomeService {
  private readonly http = inject(HttpClient);

  /** The entry to Vauban's own APIs: one of the two URLs the SPA knows (D-49). */
  read(): Observable<ApiHomeView> {
    return this.http.get<ApiHomeView>('/api');
  }
}
