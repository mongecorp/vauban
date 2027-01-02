import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { ImpactFigures } from '@shared/impact-figures';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';
import { FitsTheWindow, StaysInView } from '@shared/dialog-fit';
import { Sending } from '@shared/sending';

type EnforcementImpactView = components['schemas']['EnforcementImpactView'];
type Problem = components['schemas']['Problem'];

/** What enforcing policy on a repository would refuse, shown before it is enforced. */
@Component({
  selector: 'vb-enforcement-dialog',
  imports: [ImpactFigures, FitsTheWindow, StaysInView, HlmButtonImports, HlmDialogImports, Sending],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <hlm-dialog [state]="impact() ? 'open' : 'closed'" (closed)="cancelled.emit()">
      <ng-template hlmDialogPortal>
        @if (impact(); as impact) {
          <hlm-dialog-content [showCloseButton]="false" vbFitsTheWindow>
            <hlm-dialog-header>
              <h2 hlmDialogTitle i18n>Enforce policy on {{ repository() }}?</h2>
              <p hlmDialogDescription i18n>
                Enforcing policy would refuse {{ impact.refused }} of the
                {{ impact.judged }} artefacts {{ repository() }} holds, judged against advisory set
                {{ impact.advisorySet }}.
              </p>
            </hlm-dialog-header>
            <vb-impact-figures
              [pulledRecently]="impact.pulledRecently"
              [released]="impact.released"
              [neither]="impact.neither"
            />
            @if (impact.refusedByRule.length > 0) {
              <section aria-labelledby="refused-by-rule" class="flex flex-col gap-1">
                <h3 id="refused-by-rule" class="text-sm font-semibold" i18n>Refused by rule</h3>
                <ul class="divide-y border-b text-sm *:py-2">
                  @for (counted of impact.refusedByRule; track counted.rule) {
                    <li>{{ counted.rule }}: {{ counted.artefacts }}</li>
                  }
                </ul>
              </section>
            }
            <p class="text-sm" i18n>
              {{ impact.servedUnevaluated }} could not be judged and would still be served, as a
              pull is when policy cannot judge it.
            </p>
            @if (refusal(); as refusal) {
              <p role="alert" class="text-destructive text-sm">{{ refusal.detail }}</p>
            }
            <hlm-dialog-footer vbStaysInView>
              <button hlmBtn variant="outline" type="button" (click)="cancelled.emit()" i18n>
                Cancel
              </button>
              @if (isAdjustable()) {
                <button hlmBtn variant="outline" type="button" (click)="adjusting.emit()" i18n>
                  Adjust policy
                </button>
              }
              <button
                hlmBtn
                type="button"
                [vbSending]="isEnforcing()"
                (click)="confirmed.emit()"
                i18n
              >
                Enforce policy
              </button>
            </hlm-dialog-footer>
          </hlm-dialog-content>
        }
      </ng-template>
    </hlm-dialog>
  `,
})
export class EnforcementDialog {
  readonly repository = input.required<string>();
  readonly impact = input<EnforcementImpactView | undefined>();
  readonly refusal = input<Problem | undefined>();
  /** Whether the switch is on its way. */
  readonly isEnforcing = input(false);
  /** Whether the server offers adjusting the policy before enforcing it. */
  readonly isAdjustable = input(false);

  readonly confirmed = output();
  readonly adjusting = output();
  readonly cancelled = output();
}
