import {
  ChangeDetectionStrategy,
  Component,
  computed,
  DOCUMENT,
  inject,
  input,
} from '@angular/core';

const SIZES = {
  'gate-served': [1200, 1320],
  signin: [1440, 1630],
  stone404: [1700, 900],
} as const;

export type DrawingName = keyof typeof SIZES;

/** A drawing from `public/drawings`, by day or by night as the theme is, loaded once in view. */
@Component({
  selector: 'vb-drawing',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'block' },
  template: `
    <img
      [attr.loading]="'lazy'"
      alt=""
      [width]="size()[0]"
      [height]="size()[1]"
      [src]="source()"
      class="h-auto w-full"
    />
  `,
})
export class Drawing {
  private readonly theme = inject(DOCUMENT).documentElement.classList.contains('dark')
    ? 'dark'
    : 'light';

  public readonly name = input.required<DrawingName>();

  protected readonly size = computed(() => SIZES[this.name()]);
  protected readonly source = computed(() => `drawings/${this.name()}-${this.theme}.avif`);
}
