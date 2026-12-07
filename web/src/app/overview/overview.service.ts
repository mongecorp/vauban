import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type OverviewView = components['schemas']['OverviewView'];

@Injectable({ providedIn: 'root' })
export class OverviewService {
  private readonly http = inject(HttpClient);

  read(offered: Affordance): Observable<OverviewView> {
    return this.http.request<OverviewView>(offered.method, offered.href);
  }
}
