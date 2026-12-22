import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { components } from '@contract';

type FindingsTotalView = components['schemas']['FindingsTotalView'];

/** What the register counts across every page: announced once counted, on a line kept for it. */
@Component({
  selector: 'vb-findings-total',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <p class="text-muted-foreground min-h-5 text-sm">
      @if (total() === undefined) {
        <span aria-hidden="true" i18n>Counting…</span>
      }
      <span role="status">
        @if (total(); as counted) {
          <ng-container i18n
            >{counted.advisories, plural,
              =1 {1 advisory}
              other {{{ counted.advisories }} advisories}
            }
            ·
            {counted.holdings, plural,
              =1 {1 holding affected}
              other {{{ counted.holdings }} holdings affected}
            }</ng-container
          >
        } @else if (total() === null) {
          <ng-container i18n>The total cannot be counted for now.</ng-container>
        }
      </span>
    </p>
  `,
})
export class FindingsTotal {
  /** Undefined until counted, null when it could not be. */
  public readonly total = input.required<FindingsTotalView | null | undefined>();
}
