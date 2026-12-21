import { inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { firstValueFrom } from 'rxjs';
import { ApiHomeService } from './api-home.service';

type HomeAffordances = components['schemas']['HomeAffordances'];

/** What this install serves, held at the root: each screen enters through its own link here. */
@Injectable({ providedIn: 'root' })
export class ApiHome {
  private readonly server = inject(ApiHomeService);
  private readonly served = signal<HomeAffordances>({});
  private readonly unreadable = signal(false);
  private readonly read = signal(false);

  readonly affordances = this.served.asReadonly();
  /** The home could not be read: an absent link says nothing about what this install serves. */
  readonly isUnreadable = this.unreadable.asReadonly();
  /** The home has answered: what it offers is what this caller may follow. */
  readonly isRead = this.read.asReadonly();

  async load(): Promise<void> {
    try {
      const home = await firstValueFrom(this.server.read());
      this.served.set(home.affordances);
      this.unreadable.set(false);
      this.read.set(true);
    } catch {
      this.served.set({});
      this.unreadable.set(true);
      this.read.set(false);
    }
  }
}
