import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';

type Problem = components['schemas']['Problem'];

/** Asks before a repository stops enforcing policy. */
@Component({
  selector: 'vb-stop-enforcement-dialog',
  imports: [HlmButtonImports, HlmDialogImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <hlm-dialog [state]="isAsking() ? 'open' : 'closed'" (closed)="cancelled.emit()">
      <ng-template hlmDialogPortal>
        @if (isAsking()) {
          <hlm-dialog-content
            [showCloseButton]="false"
            class="max-h-[calc(100dvh-1rem)] w-[calc(100vw-1rem)] max-w-[calc(100%-1rem)] gap-4 overflow-y-auto p-4 wrap-anywhere sm:max-w-md sm:gap-6 sm:p-6"
          >
            <hlm-dialog-header>
              <h2 hlmDialogTitle i18n>Stop enforcing policy on {{ repository() }}?</h2>
              <p hlmDialogDescription i18n>
                Pulls from {{ repository() }} would no longer be refused by policy.
              </p>
            </hlm-dialog-header>
            @if (refusal(); as refusal) {
              <p role="alert" class="text-destructive text-sm">{{ refusal.detail }}</p>
            }
            <hlm-dialog-footer
              class="bg-popover sticky -bottom-4 -mb-4 flex-row flex-wrap justify-end pb-4 sm:-bottom-6 sm:-mb-6 sm:pb-6 [&_button]:h-auto [&_button]:min-h-9 [&_button]:whitespace-normal [&_button]:max-w-full [&_button]:wrap-normal"
            >
              <button hlmBtn variant="ghost" type="button" (click)="cancelled.emit()" i18n>
                Cancel
              </button>
              <button hlmBtn variant="destructive" type="button" (click)="confirmed.emit()" i18n>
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

  readonly confirmed = output();
  readonly cancelled = output();
}
