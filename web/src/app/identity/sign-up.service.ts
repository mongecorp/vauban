import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type RequestSignUp = components['schemas']['RequestSignUp'];

@Injectable({ providedIn: 'root' })
export class SignUpService {
  private readonly http = inject(HttpClient);

  request(offered: Affordance, request: RequestSignUp): Observable<unknown> {
    return this.http.request(offered.method, offered.href, { body: request });
  }
}
