import {
  afterRenderEffect,
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  input,
  output,
  signal,
  viewChild,
  viewChildren,
} from '@angular/core';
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

/**
 * What a list says it shows, where a screen reader listens: the filters in force, or the filters the
 * address asks for and the list does not have, with a button to clear each. Focus follows a clear
 * to the next filter to clear, or to what the list then shows.
 */
@Component({
  selector: 'vb-list-statement',
  imports: [HlmButtonImports],
  host: { class: 'flex flex-col gap-2' },
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <p #said class="text-sm" [attr.aria-live]="isLive() ? 'polite' : 'off'" tabindex="-1">
      @if (refused().length > 0) {
        <ng-container i18n>
          {refused().length, plural,
            =1 {This address asks for a filter the list doesn’t have: {{ refusedSaid() }}.}
            other {This address asks for filters the list doesn’t have: {{ refusedSaid() }}.}
          }
        </ng-container>
      } @else {
        {{ statement() }}
      }
    </p>
    @if (refused().length > 0) {
      <div class="flex flex-wrap gap-2">
        @for (refusedFilter of refused(); track refusedFilter.filter) {
          <button
            #clearing
            hlmBtn
            variant="outline"
            size="sm"
            type="button"
            (click)="cleared(refusedFilter.filter)"
            i18n
          >
            Clear {{ refusedFilter.name }}
          </button>
        }
      </div>
    }
  `,
})
export class ListStatement {
  private readonly said = viewChild.required<ElementRef<HTMLElement>>('said');
  private readonly clearings = viewChildren<ElementRef<HTMLButtonElement>>('clearing');
  /** The filters refused when a clear was asked, until the list answers with others. */
  private refusedWhenCleared: string | undefined;
  /** Announces its changes; not the one that moves focus to it, where it is read anyway. */
  protected readonly isLive = signal(true);

  /** The filters in force, said in words. */
  public readonly statement = input.required<string>();
  public readonly refused = input.required<readonly FilterNotKnown[]>();
  public readonly clear = output<string>();

  protected readonly refusedSaid = computed(() =>
    this.refused()
      .map(({ name, value }) => $localize`${name}:filter: “${value}:value:”`)
      .join(', '),
  );

  constructor() {
    afterRenderEffect(() => {
      const refused = this.refusedNames();
      if (this.refusedWhenCleared === undefined || refused === this.refusedWhenCleared) {
        return;
      }
      this.refusedWhenCleared = undefined;
      const next = this.clearings().at(0);
      if (next) {
        next.nativeElement.focus();
        this.isLive.set(true);
      } else {
        this.focus();
      }
    });
  }

  /** Stops announcing what the list says, until focus has moved to it. */
  public hush() {
    this.isLive.set(false);
  }

  /** Moves focus to what the list says it shows, which reads it there, then announces again. */
  public focus() {
    this.isLive.set(false);
    this.said().nativeElement.focus();
    setTimeout(() => this.isLive.set(true));
  }

  protected cleared(filter: string) {
    this.refusedWhenCleared = this.refusedNames();
    if (this.refused().length === 1) {
      this.hush();
    }
    this.clear.emit(filter);
  }

  private refusedNames(): string {
    return this.refused()
      .map(({ filter }) => filter)
      .join(' ');
  }
}
