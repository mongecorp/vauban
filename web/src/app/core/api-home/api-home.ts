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

  readonly affordances = this.served.asReadonly();

  async load(): Promise<void> {
    try {
      const home = await firstValueFrom(this.server.read());
      this.served.set(home.affordances);
    } catch {
      this.served.set({});
    }
  }
}
