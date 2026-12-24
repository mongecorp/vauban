import { inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { listed, problemOf } from './declared-repositories';
import { RepositoriesService } from './repositories.service';

type EnforcementImpactView = components['schemas']['EnforcementImpactView'];
type PolicyRuleView = components['schemas']['PolicyRuleView'];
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
      return;
    }
    await this.loadInheritedRules();
  }

  /** The policy rules the repository inherits, as the server answers them. */
  readonly inheritedRules = signal<PolicyRuleView[] | undefined>(undefined);

  private async loadInheritedRules(): Promise<void> {
    const offered = this.repository()?.links.inheritedRules;
    if (!offered) {
      return;
    }
    try {
      const inherited = await firstValueFrom(this.server.inheritedRules(offered));
      this.inheritedRules.set(inherited.rules);
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
    }
  }

  /** Whether the repository was just made to enforce policy, or to stop, until asked again. */
  readonly switched = signal<'enforcing' | 'stopped' | undefined>(undefined);

  /** What enforcing policy would refuse, while the person decides whether to enforce it. */
  readonly impact = signal<EnforcementImpactView | undefined>(undefined);
  readonly enforcementRefusal = signal<Problem | undefined>(undefined);

  async previewEnforcement(): Promise<void> {
    this.switched.set(undefined);
    const offered = this.repository()?.links.enforcementImpact;
    if (!offered) {
      return;
    }
    try {
      this.impact.set(await firstValueFrom(this.server.previewEnforcement(offered)));
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
    }
  }

  async enforce(): Promise<void> {
    const repository = this.repository();
    const offered = repository?.links.enableEnforcement;
    if (!repository || !offered) {
      return;
    }
    try {
      await firstValueFrom(this.server.enableEnforcement(offered));
      this.dismissEnforcement();
      this.repository.set(await firstValueFrom(this.server.read(repository.links.self)));
      this.switched.set('enforcing');
    } catch (refusal) {
      this.enforcementRefusal.set(problemOf(refusal));
    }
  }

  dismissEnforcement(): void {
    this.impact.set(undefined);
    this.enforcementRefusal.set(undefined);
  }

  /** Whether the person is being asked to confirm that the repository stops enforcing policy. */
  readonly isStopping = signal(false);
  readonly stopRefusal = signal<Problem | undefined>(undefined);

  askToStopEnforcing(): void {
    if (this.repository()?.links.disableEnforcement) {
      this.switched.set(undefined);
      this.isStopping.set(true);
    }
  }

  async stopEnforcing(): Promise<void> {
    const repository = this.repository();
    const offered = repository?.links.disableEnforcement;
    if (!repository || !offered) {
      return;
    }
    try {
      await firstValueFrom(this.server.disableEnforcement(offered));
      this.dismissStopping();
      this.repository.set(await firstValueFrom(this.server.read(repository.links.self)));
      this.switched.set('stopped');
    } catch (refusal) {
      this.stopRefusal.set(problemOf(refusal));
    }
  }

  dismissStopping(): void {
    this.isStopping.set(false);
    this.stopRefusal.set(undefined);
  }
}
