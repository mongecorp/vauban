import { ChangeDetectionStrategy, Component, input, output, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmLabelImports } from '@spartan-ng/helm/label';
import { RefusalFacts, RefusalFields } from '@shared/refusal-facts';
import {
  attestationsLimitSaid,
  ListedImage,
  listedImageSaid,
  missingImagesSaid,
} from '../listed-image';

type Problem = components['schemas']['Problem'];

/** A refusal as a promotion answers it: a policy refusal also names its rule and finding, and
 * its permanent reference. */
export type PromotionRefusal = Problem &
  Partial<RefusalFields> & {
    reference?: string;
    reason?: string;
    image?: ListedImage | null;
    missing?: ListedImage[];
    readAtMost?: number | null;
  };

/** Asks the tag an artefact takes in its target, then confirms the promotion. */
@Component({
  selector: 'vb-promotion-dialog',
  imports: [
    HlmButtonImports,
    HlmDialogImports,
    HlmInputImports,
    HlmLabelImports,
    RefusalFacts,
    RouterLink,
  ],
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
              <h2 hlmDialogTitle i18n>Promote from {{ from() }} into {{ target() }}?</h2>
              <p hlmDialogDescription i18n>
                Policy judges the artefact for {{ target() }}; it is promoted only if policy allows.
              </p>
            </hlm-dialog-header>
            <div class="flex flex-col gap-1">
              <label hlmLabel for="promotion-tag" i18n>Tag in {{ target() }}</label>
              <input
                hlmInput
                id="promotion-tag"
                type="text"
                placeholder="1.4.2"
                [value]="tag()"
                (input)="tag.set($any($event.target).value)"
              />
            </div>
            @if (refusal(); as refusal) {
              <div role="alert" class="flex flex-col gap-1 text-sm">
                <p>{{ refusal.detail }}</p>
                @if (refusal.image; as image) {
                  <p [title]="image.digest">
                    {{ listedImageSaid(image, refusal.reason, refusal.readAtMost) }}
                  </p>
                } @else if (refusal.readAtMost; as readAtMost) {
                  <p>{{ attestationsLimitSaid(readAtMost) }}</p>
                }
                @if (refusal.missing?.length) {
                  <p>{{ missingImagesSaid(refusal.missing!) }}</p>
                }
                @if (refused(refusal); as fields) {
                  <vb-refusal-facts [refusal]="fields" />
                }
                @if (refusal.reference; as reference) {
                  <a
                    class="underline underline-offset-4"
                    [routerLink]="'/supply/denials/' + reference"
                    i18n
                    >See the refusal</a
                  >
                }
              </div>
            }
            <hlm-dialog-footer
              class="bg-popover sticky -bottom-4 -mb-4 flex-row flex-wrap justify-end pb-4 sm:-bottom-6 sm:-mb-6 sm:pb-6 [&_button]:h-auto [&_button]:min-h-9 [&_button]:whitespace-normal [&_button]:max-w-full [&_button]:wrap-normal"
            >
              <button hlmBtn variant="ghost" type="button" (click)="cancelled.emit()" i18n>
                Cancel
              </button>
              <button hlmBtn type="button" [disabled]="!tag()" (click)="confirmed.emit(tag())" i18n>
                Promote
              </button>
            </hlm-dialog-footer>
          </hlm-dialog-content>
        }
      </ng-template>
    </hlm-dialog>
  `,
})
export class PromotionDialog {
  readonly from = input.required<string>();
  readonly target = input.required<string>();
  readonly isAsking = input(false);
  readonly refusal = input<PromotionRefusal | undefined>();

  readonly confirmed = output<string>();
  readonly cancelled = output();

  protected readonly tag = signal('');
  protected readonly attestationsLimitSaid = attestationsLimitSaid;
  protected readonly listedImageSaid = listedImageSaid;
  protected readonly missingImagesSaid = missingImagesSaid;

  /** The refusal's own fields, when policy refused rather than the target. */
  protected refused(refusal: PromotionRefusal): RefusalFields | undefined {
    const { rule, ruleAuthor, ruleModifiedAt } = refusal;
    return rule && ruleAuthor && ruleModifiedAt
      ? { ...refusal, rule, ruleAuthor, ruleModifiedAt }
      : undefined;
  }
}
