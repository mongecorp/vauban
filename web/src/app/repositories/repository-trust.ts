import { inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { expanded } from '@core/api-home/uri-template';
import { firstValueFrom } from 'rxjs';
import { problemOf } from './declared-repositories';
import { RepositoriesService } from './repositories.service';

type Problem = components['schemas']['Problem'];
type RepositoryTrustView = components['schemas']['RepositoryTrustView'];

/** Whom one repository trusts to sign, read through the template the home offers for it. */
@Injectable()
export class RepositoryTrust {
  private readonly server = inject(RepositoriesService);
  private readonly home = inject(ApiHome);

  readonly trust = signal<RepositoryTrustView | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);

  /** The repository whose trust was asked for last: only its answer is kept. */
  private open = '';

  async load(name: string): Promise<void> {
    this.open = name;
    this.trust.set(undefined);
    this.refusal.set(undefined);
    const template = this.home.affordances().repositoryTrust;
    if (!template) {
      return;
    }
    try {
      const href = expanded(template.href, { name });
      const trust = await firstValueFrom(this.server.trust(template.method, href));
      if (this.open === name) {
        this.trust.set(trust);
      }
    } catch (refusal) {
      if (this.open === name) {
        this.refusal.set(problemOf(refusal));
      }
    }
  }
}
