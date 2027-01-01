import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, OnDestroy, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { PoliciesService } from './policies.service';

type Affordance = components['schemas']['Affordance'];
type PolicyPreviewView = components['schemas']['PolicyPreviewView'];
type PolicyView = components['schemas']['PolicyView'];
type Problem = components['schemas']['Problem'];

/** How long a preview still being judged waits before it is read again. */
const REREAD_MS = 1_000;
/** How long a stalled preview waits before it is read again. */
const STALLED_REREAD_MS = 15_000;

/** The kinds of rule that refuse an artefact for a finding. */
const FINDING_KINDS = ['severity_threshold', 'score_threshold', 'fix_available'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`The policy is unavailable for now. Try again in a moment.`,
  status: 503,
};

/** A save just made, with the version it put in force where the policy could be read again. */
export interface SavedPolicy {
  readonly version?: number;
  readonly isUnchanged?: boolean;
}

/** The policy in force, a draft of it as text, and what the draft would refuse before it is saved. */
@Injectable()
export class PolicyDraft implements OnDestroy {
  private readonly server = inject(PoliciesService);
  private readonly home = inject(ApiHome);

  readonly inForce = signal<PolicyView | undefined>(undefined);
  readonly draft = signal('');
  readonly impact = signal<PolicyPreviewView | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  readonly saveRefusal = signal<Problem | undefined>(undefined);
  /** Why the preview's counts stopped before it was complete. */
  readonly stoppedBy = signal<Problem | undefined>(undefined);
  /** Why the draft could not be read, while the rules shown stay the version in force. */
  readonly draftRefusal = signal<Problem | undefined>(undefined);
  private reread: ReturnType<typeof setTimeout> | undefined;

  /** The draft's rules once the server has read them, else the rules in force. */
  readonly rules = computed(() => this.impact()?.rules ?? this.inForce()?.rules ?? []);
  /** The names the rules shown are disabled for that match no declared repository, where told. */
  readonly undeclaredRepositories = computed(
    () => (this.impact() ?? this.inForce())?.undeclaredRepositories ?? [],
  );
  /** Whether a rule in force refuses an artefact for a finding. */
  readonly refusesVulnerabilities = computed(() =>
    (this.inForce()?.rules ?? []).some((rule) => FINDING_KINDS.includes(rule.kind)),
  );
  readonly canSave = computed(() => !!this.inForce()?.affordances.save);

  /** Reads the policy in force; whether it was read. */
  async load(): Promise<boolean> {
    const offered = this.home.affordances().policy;
    if (!offered) {
      if (this.home.isUnreadable()) {
        this.refusal.set(UNAVAILABLE);
      }
      return false;
    }
    try {
      const read = await firstValueFrom(this.server.read(offered));
      this.inForce.set(read);
      this.draft.set(read.text);
      this.impact.set(undefined);
      return true;
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
      return false;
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
    this.stoppedBy.set(undefined);
    try {
      this.follow(await firstValueFrom(this.server.preview(offered, this.draft())));
    } catch (refusal) {
      this.draftRefusal.set(problemOf(refusal));
    }
  }

  /** Shows `read`, and reads it again from its own address until it is complete or superseded. */
  private follow(read: PolicyPreviewView): void {
    clearTimeout(this.reread);
    this.impact.set(read);
    if (read.isComplete || read.isSuperseded) {
      return;
    }
    const wait = read.isStalled ? STALLED_REREAD_MS : REREAD_MS;
    this.reread = setTimeout(() => void this.readAgain(read.links.self), wait);
  }

  private async readAgain(own: Affordance): Promise<void> {
    try {
      const read = await firstValueFrom(this.server.readPreview(own));
      if (this.impact()?.links.self.href === own.href) {
        this.follow(read);
      }
    } catch (refusal) {
      this.stoppedBy.set(problemOf(refusal));
    }
  }

  /** Saves the draft; nothing when that is refused, which the question then says. */
  async save(): Promise<SavedPolicy | undefined> {
    const inForce = this.inForce();
    const offered = inForce?.affordances.save;
    if (!inForce || !offered) {
      return undefined;
    }
    try {
      const unchanged = await firstValueFrom(
        this.server.save(offered, this.draft(), `"${inForce.version}"`),
      );
      this.dismiss();
      const isRead = await this.load();
      if (unchanged) {
        return { version: unchanged.version, isUnchanged: true };
      }
      return isRead ? { version: this.inForce()?.version } : {};
    } catch (refusal) {
      this.saveRefusal.set(problemOf(refusal));
      return undefined;
    }
  }

  ngOnDestroy(): void {
    this.dismiss();
  }

  dismiss(): void {
    clearTimeout(this.reread);
    this.impact.set(undefined);
    this.saveRefusal.set(undefined);
    this.stoppedBy.set(undefined);
  }
}

function problemOf(refusal: unknown): Problem {
  const problem = refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
  return problem?.detail ? problem : UNAVAILABLE;
}
