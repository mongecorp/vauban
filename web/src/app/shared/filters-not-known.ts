import { ChangeDetectionStrategy, Component, computed, input, output } from '@angular/core';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';

type ListRefusedProblem = components['schemas']['ListRefusedProblem'];
type Problem = components['schemas']['Problem'];

/** A filter the address asks for and the list does not have: how it is said, and its name. */
export interface FilterNotKnown {
  readonly filter: string;
  readonly name: string;
  readonly value: string;
}

const LONGEST_VALUE_SAID = 32;

/**
 * The filters a list refused, as the server names them, each with the name the page gives it and
 * the value the address asked for; none when the refusal names no filter.
 */
export function filtersNotKnown(
  refusal: Problem | ListRefusedProblem | undefined,
  names: Readonly<Record<string, string>>,
  asked: Readonly<Record<string, string | undefined>>,
): readonly FilterNotKnown[] {
  const refused = refusal && 'filters' in refusal ? (refusal.filters ?? []) : [];
  return refused.map((filter) => ({
    filter,
    name: names[filter] ?? filter,
    value: shortened(asked[filter] ?? ''),
  }));
}

function shortened(value: string): string {
  return value.length > LONGEST_VALUE_SAID ? `${value.slice(0, LONGEST_VALUE_SAID - 1)}…` : value;
}

/** Says that the address asks for filters the list does not have, with a button to clear each. */
@Component({
  selector: 'vb-filters-not-known',
  imports: [HlmButtonImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-col gap-2">
      <p class="text-sm" i18n>
        {refused().length, plural,
          =1 {This address asks for a filter the list doesn’t have: {{ said() }}.}
          other {This address asks for filters the list doesn’t have: {{ said() }}.}
        }
      </p>
      <div class="flex flex-wrap gap-2">
        @for (refusedFilter of refused(); track refusedFilter.filter) {
          <button
            hlmBtn
            variant="outline"
            size="sm"
            type="button"
            (click)="clear.emit(refusedFilter.filter)"
            i18n
          >
            Clear {{ refusedFilter.name }}
          </button>
        }
      </div>
    </div>
  `,
})
export class FiltersNotKnown {
  public readonly refused = input.required<readonly FilterNotKnown[]>();
  public readonly clear = output<string>();

  protected readonly said = computed(() =>
    this.refused()
      .map(({ name, value }) => $localize`${name}:filter: “${value}:value:”`)
      .join(', '),
  );
}
