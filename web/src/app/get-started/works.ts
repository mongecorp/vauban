import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { Drawing } from '@shared/drawing';

const SIDE_DEGREES = 72;
const FIRST_SIDE_FROM = 321;

/** The place seen from above: a side of the wall built for each step done, staked out until then. */
@Component({
  selector: 'vb-works',
  imports: [Drawing],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'relative block aspect-square' },
  template: `
    <vb-drawing name="works-country" class="absolute inset-0" />
    @if (isBuilt()) {
      <vb-drawing name="works-wall" class="absolute inset-0" />
    } @else {
      @for (isDone of steps(); track $index) {
        <vb-drawing
          [name]="isDone ? 'works-wall' : 'works-todo'"
          class="one-side absolute inset-0"
          [style.--side-from]="from($index)"
        />
      }
    }
    <vb-drawing name="works-town" class="absolute inset-0" />
  `,
})
export class Works {
  public readonly steps = input.required<readonly boolean[]>();

  protected readonly isBuilt = computed(() => this.steps().every(Boolean));

  protected from(side: number): number {
    return FIRST_SIDE_FROM + side * SIDE_DEGREES;
  }
}
