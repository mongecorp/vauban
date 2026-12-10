import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { form, FormField, FormRoot } from '@angular/forms/signals';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { AvailableArtefacts, NO_FILTERS } from '../available-artefacts';

/** The verdicts a list may be narrowed to, as the server names them. */
const VERDICTS = ['compliant', 'non-compliant', 'unevaluable', 'pending'] as const;

/** Narrows the list by name, tag or digest, and by repository, ecosystem and verdict. */
@Component({
  selector: 'vb-artefact-filters',
  imports: [FormRoot, FormField, HlmButtonImports, HlmFieldImports, HlmInputImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { '(document:keydown)': 'focusSearch($event)' },
  template: `
    <form
      [formRoot]="filterForm"
      role="search"
      aria-label="Filter artefacts"
      class="grid grid-cols-2 items-end gap-3 lg:grid-cols-5"
    >
      <hlm-field class="col-span-2">
        <label hlmFieldLabel for="artefacts-search">Search</label>
        <input
          #search
          hlmInput
          type="search"
          id="artefacts-search"
          placeholder="Name, tag or digest — press /"
          [formField]="filterForm.q"
        />
      </hlm-field>
      <hlm-field>
        <label hlmFieldLabel for="artefacts-repository">Repository</label>
        <input
          hlmInput
          type="text"
          id="artefacts-repository"
          placeholder="released/app"
          [formField]="filterForm.repository"
        />
      </hlm-field>
      <hlm-field>
        <label hlmFieldLabel for="artefacts-ecosystem">Ecosystem</label>
        <select hlmInput id="artefacts-ecosystem" [formField]="filterForm.ecosystem">
          <option value="">Any</option>
          <option value="oci">OCI</option>
        </select>
      </hlm-field>
      <hlm-field>
        <label hlmFieldLabel for="artefacts-verdict">Verdict</label>
        <select hlmInput id="artefacts-verdict" [formField]="filterForm.verdict">
          <option value="">Any</option>
          @for (verdict of verdicts; track verdict) {
            <option [value]="verdict">{{ verdict }}</option>
          }
        </select>
      </hlm-field>
      <div class="col-span-2 flex gap-2 lg:col-span-5">
        <button hlmBtn type="submit">Filter</button>
        <button hlmBtn variant="outline" type="button" (click)="clear()">Clear</button>
      </div>
    </form>
  `,
})
export class ArtefactFilters {
  private readonly available = inject(AvailableArtefacts);
  private readonly search = viewChild.required<ElementRef<HTMLInputElement>>('search');

  protected readonly verdicts = VERDICTS;
  private readonly chosen = signal({ ...NO_FILTERS });

  public readonly filterForm = form(this.chosen, () => undefined, {
    submission: { action: async (field) => this.available.filter(field().value()) },
  });

  protected clear() {
    this.chosen.set({ ...NO_FILTERS });
    return this.available.filter(NO_FILTERS);
  }

  protected focusSearch(event: KeyboardEvent) {
    if (event.key !== '/' || isTyping(event.target)) {
      return;
    }
    event.preventDefault();
    this.search().nativeElement.focus();
  }
}

function isTyping(target: EventTarget | null): boolean {
  return (
    target instanceof HTMLInputElement ||
    target instanceof HTMLSelectElement ||
    target instanceof HTMLTextAreaElement
  );
}
