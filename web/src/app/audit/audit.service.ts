import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type AuditRecordPageView = components['schemas']['AuditRecordPageView'];

@Injectable({ providedIn: 'root' })
export class AuditService {
  private readonly http = inject(HttpClient);

  /** A page of the audit record, through a link the server offered, narrowed by the filters. */
  read(offered: Affordance, filters: Record<string, string> = {}): Observable<AuditRecordPageView> {
    return this.http.get<AuditRecordPageView>(offered.href, { params: filters });
  }
}
