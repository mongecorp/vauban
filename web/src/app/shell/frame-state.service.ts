import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Observable } from 'rxjs';

type Affordance = components['schemas']['Affordance'];
type FrameView = components['schemas']['FrameView'];

@Injectable({ providedIn: 'root' })
export class FrameStateService {
  private readonly http = inject(HttpClient);

  read(offered: Affordance): Observable<FrameView> {
    return this.http.request<FrameView>(offered.method, offered.href);
  }
}
