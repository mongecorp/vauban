import { inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { listed, problemOf } from './declared-repositories';
import { RepositoriesService } from './repositories.service';

type Problem = components['schemas']['Problem'];
type RepositoryView = components['schemas']['RepositoryView'];

/** One repository's settings, reached by its name through the link the list offers for it. */
@Injectable()
export class RepositorySettings {
  private readonly server = inject(RepositoriesService);
  private readonly home = inject(ApiHome);

  readonly repository = signal<RepositoryView | undefined>(undefined);
  readonly isUndeclared = signal(false);
  readonly refusal = signal<Problem | undefined>(undefined);

  async load(name: string): Promise<void> {
    const candidates = await listed(this.server, this.home, { prefix: name });
    if ('problem' in candidates) {
      this.refusal.set(candidates.problem);
      return;
    }
    const found = candidates.repositories.find((candidate) => candidate.name === name);
    if (!found) {
      this.isUndeclared.set(true);
      return;
    }
    try {
      this.repository.set(await firstValueFrom(this.server.read(found.links.self)));
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
    }
  }
}
