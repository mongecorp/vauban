import { formatDate } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  inject,
  input,
  LOCALE_ID,
  output,
} from '@angular/core';
import { components } from '@contract';
import { authorSaid } from '@shared/author-said';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import {
  attestationsLimitSaid,
  listedImageSaid,
  missingImagesSaid,
  unpromotableBecause,
} from '../listed-image';

type PromotionPreviewView = components['schemas']['PromotionPreviewView'];
type PromotionTargetView = components['schemas']['PromotionTargetView'];

/** Where the artefact could be promoted from one repository, and what policy would say now. */
@Component({
  selector: 'vb-artefact-promotion',
  imports: [HlmButtonImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-col gap-2 rounded-md border p-3 text-sm">
      <p class="font-medium" i18n>From {{ from() }}</p>
      @for (target of targets(); track target.repository) {
        <div class="flex flex-col gap-1">
          <div class="flex flex-wrap items-center gap-2">
            <span>{{ target.repository }}</span>
            <button
              hlmBtn
              variant="outline"
              size="sm"
              type="button"
              [attr.aria-label]="previewInto(target.repository)"
              (click)="preview.emit(target)"
              i18n
            >
              Preview
            </button>
            @if (target.links.promote) {
              <button
                hlmBtn
                size="sm"
                type="button"
                [attr.aria-label]="promoteInto(target.repository)"
                (click)="promote.emit(target)"
                i18n
              >
                Promote…
              </button>
            }
          </div>
          <p role="status">{{ promotedSaid(target.repository) }}</p>
          <p role="status">
            @if (previews()[target.repository]; as foreseen) {
              @if (foreseen.missing; as missing) {
                <ng-container i18n
                  >Promotion into {{ foreseen.to }} would be refused:
                  {missing.length, plural,
                    =1 {it lists an image that {{ foreseen.from }} does not hold.}
                    other {it lists images that {{ foreseen.from }} does not hold.}
                  }</ng-container
                >
                {{ missingImagesSaid(missing) }}
              } @else {
                {{ foreseenSaid(foreseen) }}
              }
              @if (foreseen.image; as image) {
                <span [title]="image.digest">{{
                  listedImageSaid(image, foreseen.unevaluable, foreseen.readAtMost)
                }}</span>
              } @else if (foreseen.readAtMost; as readAtMost) {
                {{ attestationsLimitSaid(readAtMost) }}
              }
            }
          </p>
        </div>
      } @empty {
        @if (explanation(); as explained) {
          <p class="text-muted-foreground">{{ explained }}</p>
        } @else {
          <p class="text-muted-foreground" i18n>Nowhere you may promote into.</p>
        }
      }
    </div>
  `,
})
export class ArtefactPromotion {
  public readonly from = input.required<string>();
  public readonly targets = input.required<PromotionTargetView[]>();
  /** The server's word on why nothing is a target, when it has one. */
  public readonly explanation = input<string | null>();
  /** What policy said of each target previewed so far, by its repository. */
  public readonly previews = input.required<Readonly<Record<string, PromotionPreviewView>>>();
  /** The tag each promotion made from here took, by its target. */
  public readonly promoted = input<Readonly<Record<string, string>>>({});
  public readonly preview = output<PromotionTargetView>();
  public readonly promote = output<PromotionTargetView>();

  protected readonly attestationsLimitSaid = attestationsLimitSaid;
  protected readonly listedImageSaid = listedImageSaid;
  protected readonly missingImagesSaid = missingImagesSaid;
  private readonly locale = inject(LOCALE_ID);

  /** That a promotion into `repository` was made, and as what tag; nothing before it is. */
  protected promotedSaid(repository: string): string {
    const tag = this.promoted()[repository];
    return tag
      ? $localize`:@@promotion.made:Promoted into ${repository}:repository: as ${tag}:tag:.`
      : '';
  }

  protected previewInto(repository: string): string {
    return $localize`Preview promotion into ${repository}:repository:`;
  }

  protected promoteInto(repository: string): string {
    return $localize`Promote into ${repository}:repository:`;
  }

  /** What policy would say of a promotion, as one sentence. */
  protected foreseenSaid(foreseen: PromotionPreviewView): string {
    const to = foreseen.to;
    if (foreseen.decision === 'promotable') {
      return $localize`Promotion into ${to}:to: would be allowed by policy now.`;
    }
    const refusal = foreseen.refusal;
    if (refusal) {
      const rule = refusal.rule;
      const author = authorSaid(refusal.ruleAuthorName);
      const on = formatDate(refusal.ruleModifiedAt, 'yyyy-MM-dd', this.locale, 'UTC');
      const advisory = refusal.advisory;
      const component = refusal.component;
      if (advisory && component) {
        return $localize`Promotion into ${to}:to: would be refused by rule ${rule}:rule:, set by ${author}:author: on ${on}:on:: ${advisory}:advisory: in ${component}:component:.`;
      }
      if (advisory) {
        return $localize`Promotion into ${to}:to: would be refused by rule ${rule}:rule:, set by ${author}:author: on ${on}:on:: ${advisory}:advisory:.`;
      }
      if (component) {
        return $localize`Promotion into ${to}:to: would be refused by rule ${rule}:rule:, set by ${author}:author: on ${on}:on: in ${component}:component:.`;
      }
      return $localize`Promotion into ${to}:to: would be refused by rule ${rule}:rule:, set by ${author}:author: on ${on}:on:.`;
    }
    if (foreseen.unevaluable) {
      const because = unpromotableBecause(foreseen.unevaluable);
      return $localize`Promotion into ${to}:to: would be refused: ${because}:because:.`;
    }
    return $localize`Promotion into ${to}:to: would be refused.`;
  }
}
