import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { components } from '@contract';

type ReachableView = components['schemas']['ReachableView'];
type ScopeEntry = components['schemas']['ScopeEntry'];

/** Each action a token may be narrowed to, ticked as chosen, saying where a push also needs read. */
@Component({
  selector: 'vb-scope-choices',
  host: { class: 'flex flex-col gap-2' },
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @for (entry of choices(); track entry.repository + entry.action) {
      <div class="flex items-start gap-2 text-sm">
        <input
          class="mt-0.5 shrink-0"
          type="checkbox"
          [id]="idPrefix() + $index"
          [checked]="isChosen(entry)"
          [attr.aria-describedby]="isImageWrite(entry) ? idPrefix() + $index + '-hint' : null"
          (change)="toggled.emit(entry)"
        />
        <label class="min-w-0 wrap-anywhere" [for]="idPrefix() + $index" i18n
          >{{ entry.action }} on {{ entry.repository }}</label
        >
      </div>
      @if (isImageWrite(entry)) {
        <p [id]="idPrefix() + $index + '-hint'" role="status" class="pl-6 text-sm empty:-mt-2">
          @if (isChosen(entry) && !isChosen({ repository: entry.repository, action: 'read' })) {
            <ng-container i18n>docker push also needs read on this repository.</ng-container>
          }
        </p>
      }
    }
  `,
})
export class ScopeChoices {
  public readonly reachable = input.required<ReachableView[]>();
  public readonly chosen = input.required<ScopeEntry[]>();
  /** What each box's id starts with, unique on the page. */
  public readonly idPrefix = input.required<string>();
  public readonly toggled = output<ScopeEntry>();

  protected choices(): ScopeEntry[] {
    return this.reachable().flatMap(({ repository, actions }) =>
      actions.map((action) => ({ repository, action })),
    );
  }

  /** Whether this writes to an image repository, which `docker push` also has to read. */
  protected isImageWrite({ repository, action }: ScopeEntry): boolean {
    return (
      action === 'write' &&
      this.reachable().some(
        (reached) => reached.repository === repository && reached.ecosystem === 'oci',
      )
    );
  }

  protected isChosen(entry: ScopeEntry): boolean {
    return this.chosen().some((chosen) => isSameEntry(chosen, entry));
  }
}

export function isSameEntry(left: ScopeEntry, right: ScopeEntry): boolean {
  return left.repository === right.repository && left.action === right.action;
}
