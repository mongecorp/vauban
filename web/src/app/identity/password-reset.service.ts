import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type ResetPassword = components['schemas']['ResetPassword'];
type Affordance = components['schemas']['Affordance'];

@Injectable({ providedIn: 'root' })
export class PasswordResetService {
  private readonly http = inject(HttpClient);

  reset(offered: Affordance, reset: ResetPassword): Observable<unknown> {
    return this.http.request(offered.method, offered.href, { body: reset });
  }
}
