import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { authorSaid } from './author-said';
import { severitySaid } from './severity';

/** What a refusal names, as a denial and a refused promotion both carry it. */
export interface RefusalFields {
  readonly rule: string;
  readonly ruleAuthor: string;
  readonly ruleAuthorName?: string | null;
  readonly ruleModifiedAt: string;
  readonly advisory?: string | null;
  readonly severity?: string | null;
  readonly component?: string | null;
  readonly path?: string | null;
}

/** The rule that refused, who set it and when, and the finding behind it: the same everywhere. */
@Component({
  selector: 'vb-refusal-facts',
  imports: [DatePipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let given = refusal();
    <dl class="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-2 text-sm">
      <dt class="text-muted-foreground" i18n>Rule</dt>
      <dd i18n>
        {{ given.rule }}, set by {{ authorSaid(given.ruleAuthorName) }} on
        {{ given.ruleModifiedAt | date: 'yyyy-MM-dd HH:mm' : 'UTC' }} UTC
      </dd>
      @if (given.advisory) {
        <dt class="text-muted-foreground" i18n>Advisory</dt>
        <dd>
          {{ given.advisory }}{{ given.severity ? ' (' + severitySaid(given.severity) + ')' : '' }}
        </dd>
      }
      @if (given.component) {
        <dt class="text-muted-foreground" i18n>Component</dt>
        <dd class="break-all">{{ given.component }}</dd>
      }
      @if (given.path) {
        <dt class="text-muted-foreground" i18n>Found at</dt>
        <dd class="break-all">{{ given.path }}</dd>
      }
    </dl>
  `,
})
export class RefusalFacts {
  public readonly refusal = input.required<RefusalFields>();

  protected readonly severitySaid = severitySaid;
  protected readonly authorSaid = authorSaid;
}
