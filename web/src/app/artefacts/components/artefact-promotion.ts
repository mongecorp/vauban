import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { unevaluableBecause } from '../verdicts';

type PromotionPreviewView = components['schemas']['PromotionPreviewView'];
type PromotionTargetView = components['schemas']['PromotionTargetView'];

/** Where the artefact could be promoted from one repository, and what policy would say now. */
@Component({
  selector: 'vb-artefact-promotion',
  imports: [DatePipe, HlmButtonImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-col gap-2 rounded-md border p-3 text-sm">
      <p class="font-medium">From {{ from() }}</p>
      @for (target of targets(); track target.repository) {
        <div class="flex flex-col gap-1">
          <div class="flex flex-wrap items-center gap-2">
            <span>{{ target.repository }}</span>
            <button
              hlmBtn
              variant="outline"
              size="sm"
              type="button"
              [attr.aria-label]="'Preview promotion into ' + target.repository"
              (click)="preview.emit(target)"
            >
              Preview
            </button>
            @if (target.links.promote) {
              <button
                hlmBtn
                size="sm"
                type="button"
                [attr.aria-label]="'Promote into ' + target.repository"
                (click)="promote.emit(target)"
              >
                Promote…
              </button>
            }
          </div>
          @if (promoted()[target.repository]; as tag) {
            <p role="status">Promoted into {{ target.repository }} as {{ tag }}.</p>
          }
          @if (previews()[target.repository]; as foreseen) {
            <p role="status">
              @if (foreseen.decision === 'promotable') {
                Promotion into {{ foreseen.to }} would be allowed by policy now.
              } @else if (foreseen.refusal; as refusal) {
                Promotion into {{ foreseen.to }} would be refused by rule {{ refusal.rule }}, set by
                {{ refusal.ruleAuthor }} on {{ refusal.ruleModifiedAt | date: 'yyyy-MM-dd' : 'UTC'
                }}{{ refusal.advisory ? ': ' + refusal.advisory : ''
                }}{{ refusal.component ? ' in ' + refusal.component : '' }}.
              } @else {
                Promotion into {{ foreseen.to }} would be refused{{
                  foreseen.unevaluable ? ': ' + because(foreseen.unevaluable) : ''
                }}.
              }
            </p>
          }
        </div>
      } @empty {
        <p class="text-muted-foreground">Nowhere you may promote into.</p>
      }
    </div>
  `,
})
export class ArtefactPromotion {
  public readonly from = input.required<string>();
  public readonly targets = input.required<PromotionTargetView[]>();
  /** What policy said of each target previewed so far, by its repository. */
  public readonly previews = input.required<Readonly<Record<string, PromotionPreviewView>>>();
  /** The tag each promotion made from here took, by its target. */
  public readonly promoted = input<Readonly<Record<string, string>>>({});
  public readonly preview = output<PromotionTargetView>();
  public readonly promote = output<PromotionTargetView>();

  protected because(reason: string): string {
    return unevaluableBecause(reason);
  }
}
