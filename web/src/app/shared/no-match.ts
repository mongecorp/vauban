import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { HlmButtonImports } from '@spartan-ng/helm/button';

/** A filter in force, and the words of the button that clears it alone. */
export interface Clearing {
  readonly filter: string;
  readonly label: string;
}

/** Says that nothing matches the filters in force, with one button to clear each on its own. */
@Component({
  selector: 'vb-no-match',
  imports: [HlmButtonImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-col gap-2">
      <p class="text-muted-foreground text-sm">{{ said() }}</p>
      <div class="flex flex-wrap gap-2">
        @for (clearing of clearings(); track clearing.filter) {
          <button
            hlmBtn
            variant="outline"
            size="sm"
            type="button"
            (click)="clear.emit(clearing.filter)"
          >
            {{ clearing.label }}
          </button>
        }
      </div>
    </div>
  `,
})
export class NoMatch {
  public readonly said = input.required<string>();
  public readonly clearings = input.required<readonly Clearing[]>();
  public readonly clear = output<string>();
}
