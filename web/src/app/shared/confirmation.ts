import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';

/** Asks before an action that cannot be undone: what it is, what it ends, and the action itself. */
@Component({
  selector: 'vb-confirmation',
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
              <h2 hlmDialogTitle>{{ question() }}</h2>
              <p hlmDialogDescription>{{ consequence() }}</p>
            </hlm-dialog-header>
            <hlm-dialog-footer
              class="bg-popover sticky -bottom-4 -mb-4 flex-row flex-wrap justify-end pb-4 sm:-bottom-6 sm:-mb-6 sm:pb-6 [&_button]:h-auto [&_button]:min-h-9 [&_button]:whitespace-normal [&_button]:max-w-full [&_button]:wrap-normal"
            >
              <button hlmBtn variant="ghost" type="button" (click)="cancelled.emit()" i18n>
                Cancel
              </button>
              <button hlmBtn variant="destructive" type="button" (click)="confirmed.emit()">
                {{ action() }}
              </button>
            </hlm-dialog-footer>
          </hlm-dialog-content>
        }
      </ng-template>
    </hlm-dialog>
  `,
})
export class Confirmation {
  readonly question = input.required<string>();
  readonly consequence = input.required<string>();
  readonly action = input.required<string>();
  readonly isAsking = input(false);

  readonly confirmed = output();
  readonly cancelled = output();
}
