import { NgTemplateOutlet } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  input,
  LOCALE_ID,
} from '@angular/core';

/** The names rules are disabled for that no repository is declared as, said once for them all. */
@Component({
  selector: 'vb-undeclared-repositories',
  imports: [NgTemplateOutlet],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'contents' },
  template: `
    @if (names().length === 1) {
      <p class="text-sm" i18n="@@policy.undeclaredRepository">
        No repository is declared as <code>{{ names()[0] }}</code>, so disabling rules for it
        changes nothing yet.
      </p>
    } @else if (names().length > 1) {
      <p class="text-sm" i18n="@@policy.undeclaredRepositories">
        No repository is declared as <ng-container [ngTemplateOutlet]="either" />, so disabling
        rules for them changes nothing yet.
      </p>
      <ng-template #either>
        @for (part of parts(); track $index) {
          @if (part.type === 'element') {
            <code>{{ part.value }}</code>
          } @else {
            <span>{{ part.value }}</span>
          }
        }
      </ng-template>
    }
  `,
})
export class UndeclaredRepositories {
  readonly names = input.required<string[]>();

  private readonly disjunction = new Intl.ListFormat(inject(LOCALE_ID), { type: 'disjunction' });
  protected readonly parts = computed(() => this.disjunction.formatToParts(this.names()));
}
