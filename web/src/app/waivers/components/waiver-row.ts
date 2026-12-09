import { ChangeDetectionStrategy, Component, inject, input, signal } from '@angular/core';
import { components } from '@contract';
import { Refusal } from '@shared/refusal';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { WaiverRegister } from '../waiver-register.service';

type Problem = components['schemas']['Problem'];
type ScopeView = components['schemas']['ScopeView'];
type WaiverView = components['schemas']['WaiverView'];

/** One registered waiver: what it covers, why, until when, and its revocation where offered. */
@Component({
  selector: 'vb-waiver-row',
  imports: [HlmButtonImports, Refusal],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-col gap-2 p-3">
      <div class="flex flex-wrap items-start justify-between gap-3">
        <div class="flex min-w-0 flex-col gap-1">
          <span class="font-medium">{{ waiver().advisory }}</span>
          <span class="text-sm break-all">{{ covers(waiver().scope) }}</span>
          <span class="text-muted-foreground text-sm">
            {{ waiver().repository ?? 'a repository no longer declared' }} · {{ standing() }}
          </span>
          <span class="text-muted-foreground text-sm">“{{ waiver().justification }}”</span>
        </div>
        @if (waiver().revoke) {
          <button
            hlmBtn
            variant="outline"
            size="sm"
            type="button"
            [attr.aria-label]="'Revoke the waiver of ' + waiver().advisory"
            (click)="revoke()"
          >
            Revoke
          </button>
        }
      </div>
      @if (refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
    </div>
  `,
})
export class WaiverRow {
  private readonly register = inject(WaiverRegister);

  public readonly waiver = input.required<WaiverView>();

  protected readonly refusal = signal<Problem | undefined>(undefined);

  protected covers(scope: ScopeView): string {
    switch (scope.kind) {
      case 'finding':
        return `${scope.component} in ${scope.artefact}`;
      case 'artefact':
        return `every finding in ${scope.artefact}`;
      case 'repository':
        return `every finding in ${scope.repository}`;
      case 'component':
        return `${scope.component}, wherever it is found`;
    }
  }

  protected standing(): string {
    const { standing, expiresAt, endedAt } = this.waiver();
    if (standing === 'in-force' || standing === 'expiring') {
      return `expires ${day(expiresAt)}`;
    }
    if (standing === 'expired') {
      return `expired ${day(expiresAt)} · kept for audit`;
    }
    return `${standing} ${day(endedAt ?? expiresAt)} · kept for audit`;
  }

  protected async revoke() {
    this.refusal.set(await this.register.revoke(this.waiver()));
  }
}

function day(instant: string): string {
  return instant.slice(0, 10);
}
