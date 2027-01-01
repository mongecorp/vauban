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

  /** What enforcing policy would refuse, while the person decides whether to enforce it. */
  readonly impact = signal<EnforcementImpactView | undefined>(undefined);
  readonly enforcementRefusal = signal<Problem | undefined>(undefined);

  /** Counts what enforcing policy would refuse, answering why when that is refused. */
  async previewEnforcement(): Promise<Problem | undefined> {
    const offered = this.repository()?.links.enforcementImpact;
    if (!offered) {
      return undefined;
    }
    try {
      this.impact.set(await firstValueFrom(this.server.previewEnforcement(offered)));
      return undefined;
    } catch (refusal) {
      return problemOf(refusal);
    }
  }

  /** Makes the repository enforce policy; whether it now does. */
  async enforce(): Promise<boolean> {
    const offered = this.repository()?.links.enableEnforcement;
    if (!offered) {
      return false;
    }
    try {
      await firstValueFrom(this.server.enableEnforcement(offered));
    } catch (refusal) {
      this.enforcementRefusal.set(problemOf(refusal));
      return false;
    }
    this.dismissEnforcement();
    await this.readAgain();
    return true;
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
      this.isStopping.set(true);
    }
  }

  /** Makes the repository stop enforcing policy; whether it has. */
  async stopEnforcing(): Promise<boolean> {
    const offered = this.repository()?.links.disableEnforcement;
    if (!offered) {
      return false;
    }
    try {
      await firstValueFrom(this.server.disableEnforcement(offered));
    } catch (refusal) {
      this.stopRefusal.set(problemOf(refusal));
      return false;
    }
    this.dismissStopping();
    await this.readAgain();
    return true;
  }

  private async readAgain(): Promise<void> {
    const self = this.repository()?.links.self;
    if (!self) {
      return;
    }
    try {
      this.repository.set(await firstValueFrom(this.server.read(self)));
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
    }
  }

  dismissStopping(): void {
    this.isStopping.set(false);
    this.stopRefusal.set(undefined);
  }
}
