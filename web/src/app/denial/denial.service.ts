import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type DenialView = components['schemas']['DenialView'];

@Injectable({ providedIn: 'root' })
export class DenialService {
  private readonly http = inject(HttpClient);

  /** The denial at the address the server's template expanded to. */
  read(href: string): Observable<DenialView> {
    return this.http.get<DenialView>(href);
  }
}
