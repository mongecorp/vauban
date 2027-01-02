import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';
import { FitsTheWindow, StaysInView } from '@shared/dialog-fit';
import { Sending } from '@shared/sending';

type Problem = components['schemas']['Problem'];

/** Asks before a repository stops enforcing policy. */
@Component({
  selector: 'vb-stop-enforcement-dialog',
  imports: [FitsTheWindow, StaysInView, HlmButtonImports, HlmDialogImports, Sending],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <hlm-dialog [state]="isAsking() ? 'open' : 'closed'" (closed)="cancelled.emit()">
      <ng-template hlmDialogPortal>
        @if (isAsking()) {
          <hlm-dialog-content [showCloseButton]="false" vbFitsTheWindow>
            <hlm-dialog-header>
              <h2 hlmDialogTitle i18n>Stop enforcing policy on {{ repository() }}?</h2>
              <p hlmDialogDescription i18n>
                Pulls from {{ repository() }} would no longer be refused by policy.
              </p>
            </hlm-dialog-header>
            @if (refusal(); as refusal) {
              <p role="alert" class="text-destructive text-sm">{{ refusal.detail }}</p>
            }
            <hlm-dialog-footer vbStaysInView>
              <button hlmBtn variant="ghost" type="button" (click)="cancelled.emit()" i18n>
                Cancel
              </button>
              <button
                hlmBtn
                variant="destructive"
                type="button"
                [vbSending]="isStopping()"
                (click)="confirmed.emit()"
                i18n
              >
                Stop enforcing
              </button>
            </hlm-dialog-footer>
          </hlm-dialog-content>
        }
      </ng-template>
    </hlm-dialog>
  `,
})
export class StopEnforcementDialog {
  readonly repository = input.required<string>();
  readonly isAsking = input(false);
  readonly refusal = input<Problem | undefined>();
  /** Whether the switch is on its way. */
  readonly isStopping = input(false);

  readonly confirmed = output();
  readonly cancelled = output();
}
