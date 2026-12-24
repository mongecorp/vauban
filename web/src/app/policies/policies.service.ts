import { HttpClient, HttpHeaders } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type PolicyPreviewView = components['schemas']['PolicyPreviewView'];
type PolicyView = components['schemas']['PolicyView'];
type PolicyUnchangedView = components['schemas']['PolicyUnchangedView'];

const TEXT = new HttpHeaders({ 'Content-Type': 'text/plain' });

@Injectable({ providedIn: 'root' })
export class PoliciesService {
  private readonly http = inject(HttpClient);

  read(offered: Affordance): Observable<PolicyView> {
    return this.http.request<PolicyView>(offered.method, offered.href);
  }

  preview(offered: Affordance, draft: string): Observable<PolicyPreviewView> {
    return this.http.request<PolicyPreviewView>(offered.method, offered.href, {
      body: draft,
      headers: TEXT,
    });
  }

  readPreview(own: Affordance): Observable<PolicyPreviewView> {
    return this.http.request<PolicyPreviewView>(own.method, own.href);
  }

  /** `version` is the ETag of the policy the draft was read over. */
  /** Saves the draft; answers the version that stays in force when it changes nothing. */
  save(
    offered: Affordance,
    draft: string,
    version: string,
  ): Observable<PolicyUnchangedView | null> {
    return this.http.request<PolicyUnchangedView | null>(offered.method, offered.href, {
      body: draft,
      headers: TEXT.set('If-Match', version),
    });
  }
}
