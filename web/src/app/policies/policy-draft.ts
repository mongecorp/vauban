import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { PoliciesService } from './policies.service';

type PolicyPreviewView = components['schemas']['PolicyPreviewView'];
type PolicyView = components['schemas']['PolicyView'];
type Problem = components['schemas']['Problem'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`The policy is unavailable for now. Try again in a moment.`,
  status: 503,
};

/** The policy in force, a draft of it as text, and what the draft would refuse before it is saved. */
@Injectable()
export class PolicyDraft {
  private readonly server = inject(PoliciesService);
  private readonly home = inject(ApiHome);

  readonly inForce = signal<PolicyView | undefined>(undefined);
  readonly draft = signal('');
  readonly impact = signal<PolicyPreviewView | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  readonly saveRefusal = signal<Problem | undefined>(undefined);
  /** Why the draft could not be read, while the rules shown stay the version in force. */
  readonly draftRefusal = signal<Problem | undefined>(undefined);

  /** The draft's rules once the server has read them, else the rules in force. */
  readonly rules = computed(() => this.impact()?.rules ?? this.inForce()?.rules ?? []);
  readonly canSave = computed(() => !!this.inForce()?.affordances.save);

  async load(): Promise<void> {
    const offered = this.home.affordances().policy;
    if (!offered) {
      return;
    }
    try {
      const read = await firstValueFrom(this.server.read(offered));
      this.inForce.set(read);
      this.draft.set(read.text);
      this.impact.set(undefined);
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
    }
  }

  edit(text: string): void {
    this.draft.set(text);
  }

  /** What the draft would refuse, asked before it may be saved. */
  async preview(): Promise<void> {
    const offered = this.inForce()?.affordances.preview;
    if (!offered) {
      return;
    }
    this.draftRefusal.set(undefined);
    try {
      this.impact.set(await firstValueFrom(this.server.preview(offered, this.draft())));
    } catch (refusal) {
      this.draftRefusal.set(problemOf(refusal));
    }
  }

  async save(): Promise<void> {
    const inForce = this.inForce();
    const offered = inForce?.affordances.save;
    if (!inForce || !offered) {
      return;
    }
    try {
      await firstValueFrom(this.server.save(offered, this.draft(), `"${inForce.version}"`));
      this.dismiss();
      await this.load();
    } catch (refusal) {
      this.saveRefusal.set(problemOf(refusal));
    }
  }

  dismiss(): void {
    this.impact.set(undefined);
    this.saveRefusal.set(undefined);
  }
}

function problemOf(refusal: unknown): Problem {
  const problem = refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
  return problem?.detail ? problem : UNAVAILABLE;
}
