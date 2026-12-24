import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';

type EnforcementImpactView = components['schemas']['EnforcementImpactView'];
type Problem = components['schemas']['Problem'];

/** What enforcing policy on a repository would refuse, shown before it is enforced. */
@Component({
  selector: 'vb-enforcement-dialog',
  imports: [HlmButtonImports, HlmDialogImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <hlm-dialog [state]="impact() ? 'open' : 'closed'" (closed)="cancelled.emit()">
      <ng-template hlmDialogPortal>
        @if (impact(); as impact) {
          <hlm-dialog-content
            [showCloseButton]="false"
            class="max-h-[calc(100dvh-1rem)] w-[calc(100vw-1rem)] max-w-[calc(100%-1rem)] gap-4 overflow-y-auto p-4 wrap-anywhere sm:max-w-md sm:gap-6 sm:p-6"
          >
            <hlm-dialog-header>
              <h2 hlmDialogTitle i18n>Enforce policy on {{ repository() }}?</h2>
              <p hlmDialogDescription i18n>
                Enforcing policy would refuse {{ impact.refused }} of the
                {{ impact.judged }} artefacts {{ repository() }} holds, judged against advisory set
                {{ impact.advisorySet }}.
              </p>
            </hlm-dialog-header>
            <ul class="flex flex-col gap-1 text-sm">
              @if (impact.pulledRecently != null) {
                <li i18n>{{ impact.pulledRecently }} pulled in the last 7 days</li>
              } @else {
                <li i18n>How many were pulled in the last 7 days is unknown</li>
              }
              <li i18n>{{ impact.released }} released</li>
              <li i18n>{{ impact.neither }} neither pulled lately nor released</li>
            </ul>
            @if (impact.refusedByRule.length > 0) {
              <section aria-labelledby="refused-by-rule" class="flex flex-col gap-1">
                <h3
                  id="refused-by-rule"
                  class="text-muted-foreground text-xs font-semibold uppercase"
                  i18n
                >
                  Refused by rule
                </h3>
                <ul class="text-sm">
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
            <hlm-dialog-footer
              class="bg-popover sticky -bottom-4 -mb-4 flex-row flex-wrap justify-end pb-4 sm:-bottom-6 sm:-mb-6 sm:pb-6 [&_button]:h-auto [&_button]:min-h-9 [&_button]:whitespace-normal [&_button]:max-w-full [&_button]:wrap-normal"
            >
              <button hlmBtn variant="ghost" type="button" (click)="cancelled.emit()" i18n>
                Cancel
              </button>
              @if (isAdjustable()) {
                <button hlmBtn type="button" (click)="adjusting.emit()" i18n>Adjust policy</button>
              }
              <button hlmBtn type="button" (click)="confirmed.emit()" i18n>Enforce policy</button>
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
  /** Whether the server offers adjusting the policy before enforcing it. */
  readonly isAdjustable = input(false);

  readonly confirmed = output();
  readonly adjusting = output();
  readonly cancelled = output();
}
