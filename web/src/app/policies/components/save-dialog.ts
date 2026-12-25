import { ChangeDetectionStrategy, Component, computed, input, output } from '@angular/core';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';
import { FitsTheWindow, StaysInView } from '@shared/dialog-fit';
import { UndeclaredRepositories } from './undeclared-repositories';

type PolicyPreviewView = components['schemas']['PolicyPreviewView'];
type Problem = components['schemas']['Problem'];

/** What a draft policy would refuse, computed by the server and shown before it is saved. */
@Component({
  selector: 'vb-save-dialog',
  imports: [FitsTheWindow, HlmButtonImports, HlmDialogImports, StaysInView, UndeclaredRepositories],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <hlm-dialog [state]="impact() ? 'open' : 'closed'" (closed)="cancelled.emit()">
      <ng-template hlmDialogPortal>
        @if (impact(); as impact) {
          <hlm-dialog-content [showCloseButton]="false" vbFitsTheWindow>
            <hlm-dialog-header>
              <h2 hlmDialogTitle i18n>Save this policy?</h2>
              <p hlmDialogDescription>
                @if (impact.isComplete) {
                  <ng-container i18n>
                    This draft would refuse {{ impact.refused }} of the
                    {{ impact.judged }} artefacts held, judged against advisory set
                    {{ impact.advisorySet }}.
                  </ng-container>
                } @else {
                  <ng-container i18n>
                    So far, this draft would refuse {{ impact.refused }} of the
                    {{ impact.judged }} artefacts judged, against advisory set
                    {{ impact.advisorySet }}.
                  </ng-container>
                }
              </p>
            </hlm-dialog-header>
            <p role="status" class="text-muted-foreground text-sm">{{ progressSaid() }}</p>
            <ul class="flex flex-col gap-1 text-sm">
              @if (impact.pulledRecently != null) {
                <li i18n>{{ impact.pulledRecently }} pulled in the last 7 days</li>
              } @else {
                <li i18n>How many were pulled in the last 7 days is unknown</li>
              }
              <li i18n>{{ impact.released }} released</li>
              <li i18n>{{ impact.neither }} neither pulled lately nor released</li>
            </ul>
            @if (impact.refusedByRepository.length > 0 || impact.refusedElsewhere) {
              <section aria-labelledby="refused-by-repository" class="flex flex-col gap-1">
                <h3
                  id="refused-by-repository"
                  class="text-muted-foreground text-xs font-semibold uppercase"
                  i18n
                >
                  Refused by repository
                </h3>
                <ul class="text-sm">
                  @for (counted of impact.refusedByRepository; track counted.repository) {
                    <li>{{ counted.repository }}: {{ counted.artefacts }}</li>
                  }
                  @if (impact.refusedElsewhere; as elsewhere) {
                    <li i18n>
                      {{ elsewhere.artefacts }} refused in
                      {elsewhere.repositories, plural,
                        =1 {1 repository}
                        other {{{ elsewhere.repositories }} repositories}
                      }
                      you may not read
                    </li>
                  }
                </ul>
              </section>
            }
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
            @if (impact.holdsComments) {
              <p class="text-sm" i18n>
                Comments are not kept: a saved policy holds its rules only.
              </p>
            }
            <vb-undeclared-repositories [names]="impact.undeclaredRepositories" />
            @if (refusal(); as refusal) {
              <p role="alert" class="text-destructive text-sm">{{ refusal.detail }}</p>
            }
            <hlm-dialog-footer vbStaysInView>
              <button hlmBtn variant="ghost" type="button" (click)="cancelled.emit()" i18n>
                Cancel
              </button>
              <button hlmBtn type="button" (click)="confirmed.emit()" i18n>Save policy</button>
            </hlm-dialog-footer>
          </hlm-dialog-content>
        }
      </ng-template>
    </hlm-dialog>
  `,
})
export class SaveDialog {
  readonly impact = input<PolicyPreviewView | undefined>();
  readonly refusal = input<Problem | undefined>();
  readonly stoppedBy = input<Problem | undefined>();

  /** How far the counts have come, as one sentence, so that a change to it is announced once. */
  protected readonly progressSaid = computed(() => {
    const impact = this.impact();
    const stopped = this.stoppedBy();
    if (!impact) {
      return '';
    }
    if (impact.isSuperseded) {
      return $localize`:@@policy-preview.superseded:These counts stopped where they are: another preview started.`;
    }
    if (stopped) {
      return $localize`:@@policy-preview.stopped:These counts stopped where they are: ${stopped.detail}:reason:`;
    }
    if (impact.isStalled) {
      return $localize`:@@policy-preview.stalled:These counts have not moved for a minute. They refine again if counting resumes.`;
    }
    if (!impact.isComplete) {
      return $localize`:@@policy-preview.judging:Still judging what the repositories hold; the counts refine as it goes.`;
    }
    return '';
  });

  readonly confirmed = output();
  readonly cancelled = output();
}
