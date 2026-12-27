import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { severitySaid } from './severity';

const REACHED: Readonly<Record<string, number>> = {
  low: 1,
  moderate: 2,
  medium: 2,
  high: 3,
  critical: 4,
};

/** A severity in words, beside a scale of four bars it fills as far as it reaches. */
@Component({
  selector: 'vb-severity-scale',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'inline-flex items-center gap-1.5 font-medium whitespace-nowrap' },
  template: `
    <span class="flex h-3 items-end gap-0.5" aria-hidden="true">
      @for (height of heights; track height; let at = $index) {
        <span
          class="w-[3px] bg-current"
          [class]="height"
          [class.opacity-25]="at >= reached()"
          [attr.data-reached]="at < reached()"
        ></span>
      }
    </span>
    <span>{{ said() }}</span>
  `,
})
export class SeverityScale {
  public readonly severity = input.required<string>();

  protected readonly heights = ['h-1', 'h-1.5', 'h-2.5', 'h-3'];
  protected readonly reached = computed(() => REACHED[this.severity().toLowerCase()] ?? 0);
  protected readonly said = computed(() => severitySaid(this.severity()));
}
