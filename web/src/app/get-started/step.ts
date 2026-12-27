import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { signCheck } from '@shared/signs';

/** One Get started step: its how-to while open, its heading and the word done once done. */
@Component({
  selector: 'li[vbStep]',
  imports: [NgIcon],
  providers: [provideIcons({ signCheck })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex items-start gap-3 py-4' },
  template: `
    <span
      class="column-title grid size-6.5 shrink-0 place-items-center rounded-full border"
      [class]="
        isDone()
          ? 'bg-primary border-primary text-primary-foreground'
          : 'border-input border-dashed'
      "
      aria-hidden="true"
    >
      @if (isDone()) {
        <ng-icon name="signCheck" />
      } @else {
        {{ position() }}
      }
    </span>
    <div class="flex min-w-0 flex-1 flex-col gap-3 pt-0.5">
      <h2 class="font-semibold">
        <span class="sr-only">{{ position() }} · </span>{{ heading() }}
      </h2>
      @if (!isDone()) {
        <ng-content />
      }
    </div>
    @if (isDone()) {
      <span class="text-muted-foreground pt-0.5 text-sm" i18n>Done</span>
    }
  `,
})
export class Step {
  public readonly position = input.required<number>();
  public readonly heading = input.required<string>();
  public readonly isDone = input.required<boolean>();
}
