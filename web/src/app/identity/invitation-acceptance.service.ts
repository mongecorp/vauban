import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type AcceptInvitation = components['schemas']['AcceptInvitation'];
type Affordance = components['schemas']['Affordance'];

@Injectable({ providedIn: 'root' })
export class InvitationAcceptanceService {
  private readonly http = inject(HttpClient);

  accept(offered: Affordance, acceptance: AcceptInvitation): Observable<unknown> {
    return this.http.request(offered.method, offered.href, { body: acceptance });
  }
}
