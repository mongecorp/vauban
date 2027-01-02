import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { components } from '@contract';
import { authorSaid } from '@shared/author-said';

type PolicyRuleView = components['schemas']['PolicyRuleView'];

/** Each rule, what it asks of an artefact, and who last changed it. */
@Component({
  selector: 'vb-rule-list',
  imports: [DatePipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <ol class="ruled item-list divide-y border-b">
      @for (rule of rules(); track rule.id) {
        <li class="flex items-start gap-3 text-sm">
          <span
            class="column-title border-input grid size-6.5 shrink-0 place-items-center rounded-full border"
            aria-hidden="true"
            >{{ $index + 1 }}</span
          >
          <div class="flex min-w-0 flex-col gap-1">
            <p class="font-semibold">{{ rule.id }}</p>
            <p class="text-muted-foreground">{{ rule.kind }}</p>
            @if (rule.parameters.length > 0) {
              <ul>
                @for (parameter of rule.parameters; track parameter.name) {
                  <li>{{ parameter.name }}: {{ parameter.value }}</li>
                }
              </ul>
            }
            <p class="text-muted-foreground" i18n>
              Last changed by {{ authorSaid(rule.authorName) }} on
              {{ rule.modifiedAt | date: 'yyyy-MM-dd HH:mm' : 'UTC' }} UTC
            </p>
            @if (rule.disabledFor.length > 0) {
              <p i18n>Not inherited by {{ rule.disabledFor.join(', ') }}</p>
            }
          </div>
        </li>
      } @empty {
        <li class="text-muted-foreground py-3 text-sm" i18n>No rule: every artefact is served.</li>
      }
    </ol>
  `,
})
export class RuleList {
  readonly rules = input.required<PolicyRuleView[]>();

  protected readonly authorSaid = authorSaid;
}
