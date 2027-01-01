import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';
import { FitsTheWindow, StaysInView } from '@shared/dialog-fit';

/** Asks before an action that cannot be undone: what it is, what it ends, and the action itself. */
@Component({
  selector: 'vb-confirmation',
  host: { class: 'contents' },
  imports: [FitsTheWindow, StaysInView, HlmButtonImports, HlmDialogImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <hlm-dialog [state]="isAsking() ? 'open' : 'closed'" (closed)="cancelled.emit()">
      <ng-template hlmDialogPortal>
        @if (isAsking()) {
          <hlm-dialog-content [showCloseButton]="false" vbFitsTheWindow>
            <hlm-dialog-header>
              <h2 hlmDialogTitle>{{ question() }}</h2>
              <p hlmDialogDescription>{{ consequence() }}</p>
            </hlm-dialog-header>
            <hlm-dialog-footer vbStaysInView>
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
