import { Injectable, signal } from '@angular/core';

/** The name a screen gives itself once it knows it, read by the trail as its last crumb. */
@Injectable({ providedIn: 'root' })
export class TrailName {
  readonly name = signal<string | undefined>(undefined);
}
