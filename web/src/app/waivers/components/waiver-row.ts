import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  input,
  signal,
  viewChild,
} from '@angular/core';
import { components } from '@contract';
import { Confirmation } from '@shared/confirmation';
import { HlmButtonImports } from '@spartan-ng/helm/button';

type ScopeView = components['schemas']['ScopeView'];
type WaiverView = components['schemas']['WaiverView'];

/** One registered waiver: what it covers, why, until when, and its revocation where offered. */
@Component({
  selector: 'vb-waiver-row',
  imports: [Confirmation, HlmButtonImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-col gap-2 py-3">
      <div class="flex flex-wrap items-start justify-between gap-3">
        <div class="flex min-w-0 flex-col gap-1">
          <span class="font-medium">{{ waiver().advisory }}</span>
          <span class="text-sm break-all">{{ covers(waiver().scope) }}</span>
          @if (waiver().coversUpstream && isInForce()) {
            <span
              class="text-muted-foreground text-sm break-words"
              i18n="@@waiver.rowCoversUpstream"
              >Also covers any advisory that comes from
              <code class="font-mono">{{ waiver().advisory }}</code> alone, even one published since
              it was granted.</span
            >
          }
          <span class="text-muted-foreground text-sm">
            @if (waiver().repository; as repository) {
              {{ repository }} · {{ standing() }}
            } @else {
              <ng-container i18n>a repository no longer declared</ng-container> ·
              {{ standing() }}
            }
          </span>
          <span class="text-muted-foreground text-sm">“{{ waiver().justification }}”</span>
        </div>
        @if (waiver().revoke) {
          <button
            #revokeButton
            hlmBtn
            variant="outline"
            size="sm"
            type="button"
            [attr.aria-label]="revokeLabel()"
            (click)="isAskingToRevoke.set(true)"
            i18n
          >
            Revoke…
          </button>
          <vb-confirmation
            [question]="revokeQuestion()"
            consequence="What it covers is judged again without it, and may then be refused. A revoked waiver is not put back: you would grant another."
            i18n-consequence
            action="Revoke waiver"
            i18n-action
            [isAsking]="isAskingToRevoke()"
            (confirmed)="revoke()"
            (cancelled)="isAskingToRevoke.set(false)"
          />
        }
      </div>
    </div>
  `,
})
export class WaiverRow {
  public readonly waiver = input.required<WaiverView>();
  public readonly revoking = input.required<(waiver: WaiverView) => Promise<void>>();

  private readonly revokeButton = viewChild<ElementRef<HTMLElement>>('revokeButton');

  protected readonly isAskingToRevoke = signal(false);

  protected covers(scope: ScopeView): string {
    switch (scope.kind) {
      case 'finding':
        return $localize`${scope.component}:component: in ${scope.artefact}:artefact:`;
      case 'artefact':
        return $localize`every finding in ${scope.artefact}:artefact:`;
      case 'repository':
        return $localize`every finding in ${scope.repository}:repository:`;
      case 'component':
        return $localize`${scope.component}:component:, wherever it is found`;
    }
  }

  protected isInForce(): boolean {
    return ['in-force', 'expiring'].includes(this.waiver().standing);
  }

  protected standing(): string {
    const { standing, expiresAt, endedAt } = this.waiver();
    if (this.isInForce()) {
      return $localize`expires ${day(expiresAt)}:day:`;
    }
    if (standing === 'expired') {
      return $localize`expired ${day(expiresAt)}:day: · kept for audit`;
    }
    const ended = day(endedAt ?? expiresAt);
    if (standing === 'revoked') {
      return $localize`revoked ${ended}:day: · kept for audit`;
    }
    return $localize`lapsed ${ended}:day: · kept for audit`;
  }

  protected revokeLabel(): string {
    const { advisory, scope } = this.waiver();
    return $localize`Revoke the waiver of ${advisory}:advisory: for ${this.covers(scope)}:scope:…`;
  }

  protected revokeQuestion(): string {
    const { advisory, scope } = this.waiver();
    return $localize`:@@waiver.revoke-question:Revoke the waiver of ${advisory}:advisory: for ${this.covers(scope)}:scope:?`;
  }

  protected revoke(): Promise<void> {
    this.isAskingToRevoke.set(false);
    return this.revoking()(this.waiver());
  }

  /** Moves focus to its Revoke. */
  focus(): void {
    this.revokeButton()?.nativeElement.focus();
  }
}

function day(instant: string): string {
  return instant.slice(0, 10);
}
