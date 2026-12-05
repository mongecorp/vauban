import { HttpClient, HttpResponse } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type PendingSessionView = components['schemas']['PendingSessionView'];
type SessionView = components['schemas']['SessionView'];
type SignIn = components['schemas']['SignIn'];

@Injectable({ providedIn: 'root' })
export class SessionService {
  private readonly http = inject(HttpClient);

  /** The session the cookie refers to; without one, a 401 carrying what to do instead. */
  read(): Observable<SessionView> {
    return this.http.get<SessionView>('/api/session');
  }

  signIn(
    offered: Affordance,
    credentials: SignIn,
  ): Observable<HttpResponse<SessionView | PendingSessionView>> {
    return this.http.request<SessionView | PendingSessionView>(offered.method, offered.href, {
      body: credentials,
      observe: 'response',
    });
  }

  signOut(offered: Affordance): Observable<unknown> {
    return this.http.request(offered.method, offered.href);
  }

  /** A step a pending session offered: what completes it, or what leads there. */
  follow<T>(offered: Affordance, body?: object): Observable<T> {
    return this.http.request<T>(offered.method, offered.href, { body });
  }
}
