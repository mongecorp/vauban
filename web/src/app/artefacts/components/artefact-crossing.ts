import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { Drawing } from '@shared/drawing';

/** How far an artefact gets: through every wall, held at the last, or at the first. */
export type Crossing = 'passed' | 'refused' | 'composition-unknown';

const CART: Readonly<Record<Crossing, string>> = {
  passed: 'left-[71.96%]',
  refused: 'left-[54.82%]',
  'composition-unknown': 'left-[6.61%]',
};

const PORTCULLIS: Readonly<Partial<Record<Crossing, string>>> = {
  refused: 'left-[67.5%]',
  'composition-unknown': 'left-[26.07%]',
};

/** The artefact as a cart on its way through the walls, stopped where its verdict stops it. */
@Component({
  selector: 'vb-artefact-crossing',
  imports: [Drawing],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'relative block' },
  template: `
    <vb-drawing name="crossing" />
    <vb-drawing name="cart" class="absolute top-[55.33%] w-[11.79%]" [class]="cart()" />
    @if (portcullis(); as portcullis) {
      <vb-drawing name="portcullis" class="absolute top-[48.89%] w-[5.36%]" [class]="portcullis" />
    }
  `,
})
export class ArtefactCrossing {
  public readonly crossing = input.required<Crossing>();

  protected readonly cart = computed(() => CART[this.crossing()]);
  protected readonly portcullis = computed(() => PORTCULLIS[this.crossing()]);
}
