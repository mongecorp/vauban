import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { components } from '@contract';

type PolicyRuleView = components['schemas']['PolicyRuleView'];

/** Each rule, what it asks of an artefact, and who last changed it. */
@Component({
  selector: 'vb-rule-list',
  imports: [DatePipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <ol class="flex flex-col gap-3">
      @for (rule of rules(); track rule.id) {
        <li class="border-border flex flex-col gap-1 rounded-md border p-3 text-sm">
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
            Last changed by {{ rule.authorName ?? removedPrincipal }} on
            {{ rule.modifiedAt | date: 'yyyy-MM-dd HH:mm' : 'UTC' }} UTC
          </p>
          @if (rule.disabledFor.length > 0) {
            <p i18n>Not inherited by {{ rule.disabledFor.join(', ') }}</p>
          }
        </li>
      } @empty {
        <li class="text-muted-foreground text-sm" i18n>No rule: every artefact is served.</li>
      }
    </ol>
  `,
})
export class RuleList {
  readonly rules = input.required<PolicyRuleView[]>();

  protected readonly removedPrincipal = $localize`:@@principal.removed:a removed principal`;
}
