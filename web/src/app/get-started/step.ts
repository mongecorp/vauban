import { ChangeDetectionStrategy, Component, input } from '@angular/core';

/** One Get started step: its how-to while open, its heading and the word done once done. */
@Component({
  selector: 'li[vbStep]',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    class: 'flex gap-3 rounded-lg border p-4',
    '[class.flex-col]': '!isDone()',
    '[class.flex-wrap]': 'isDone()',
    '[class.items-baseline]': 'isDone()',
  },
  template: `
    <h2 class="flex-1 font-medium">
      @if (isDone()) {
        <span class="text-compliant font-bold" aria-hidden="true">✓</span>
      } @else {
        <span class="text-muted-foreground" aria-hidden="true">○</span>
      }
      {{ heading() }}
    </h2>
    @if (isDone()) {
      <span class="text-muted-foreground text-sm" i18n>Done</span>
    } @else {
      <ng-content />
    }
  `,
})
export class Step {
  public readonly heading = input.required<string>();
  public readonly isDone = input.required<boolean>();
}
