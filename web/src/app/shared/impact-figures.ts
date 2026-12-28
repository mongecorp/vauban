import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { Sign } from './sign';

/** What the artefacts policy would refuse weigh: pulled lately, released, or neither. */
@Component({
  selector: 'vb-impact-figures',
  imports: [Sign],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <ul
      class="grid gap-3 text-sm sm:grid-cols-3 [&>li]:pt-3 [&>li>span]:page-title [&>li>span]:block"
    >
      @if (pulledRecently() !== undefined && pulledRecently() !== null) {
        <li class="ruled" i18n>
          <span>{{ pulledRecently() }}</span> pulled in the last 7 days
        </li>
      } @else {
        <li class="ruled">
          <vb-sign name="signQuestion" class="align-text-bottom" />
          <ng-container i18n>How many were pulled in the last 7 days is unknown</ng-container>
        </li>
      }
      <li class="ruled" i18n>
        <span>{{ released() }}</span> released
      </li>
      <li class="ruled" i18n>
        <span>{{ neither() }}</span> neither pulled lately nor released
      </li>
    </ul>
  `,
})
export class ImpactFigures {
  public readonly pulledRecently = input.required<number | null | undefined>();
  public readonly released = input.required<number>();
  public readonly neither = input.required<number>();
}
