import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type SessionView = components['schemas']['SessionView'];

@Injectable({ providedIn: 'root' })
export class IdentityService {
  private readonly http = inject(HttpClient);

  /** The session the cookie refers to; without one, a 401 carrying what to do instead. */
  session(): Observable<SessionView> {
    return this.http.get<SessionView>('/api/session');
  }
}
