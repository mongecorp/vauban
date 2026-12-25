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
          <p role="status" [attr.title]="previews()[target.repository]?.image?.digest">
            {{ previewSaid(target.repository) }}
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

  /** What a preview of a promotion into `repository` foresees, in one sentence; nothing before one. */
  protected previewSaid(repository: string): string {
    const foreseen = this.previews()[repository];
    if (!foreseen) {
      return '';
    }
    const said = foreseen.missing
      ? followedBy(this.missingSaid(foreseen), missingImagesSaid(foreseen.missing))
      : this.foreseenSaid(foreseen);
    if (foreseen.image) {
      return followedBy(
        said,
        listedImageSaid(foreseen.image, foreseen.unevaluable, foreseen.readAtMost),
      );
    }
    return foreseen.readAtMost
      ? followedBy(said, attestationsLimitSaid(foreseen.readAtMost))
      : said;
  }

  private missingSaid({ to, from, missing }: PromotionPreviewView): string {
    return missing?.length === 1
      ? $localize`:@@promotion.missing-one:Promotion into ${to}:to: would be refused: it lists an image that ${from}:from: does not hold.`
      : $localize`:@@promotion.missing-several:Promotion into ${to}:to: would be refused: it lists images that ${from}:from: does not hold.`;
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

/** One sentence, then the next, as a reader says them. */
function followedBy(sentence: string, next: string): string {
  return $localize`:@@sentence.then:${sentence}:sentence: ${next}:next:`;
}
