import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  inject,
  linkedSignal,
  viewChild,
} from '@angular/core';
import { form, FormField, FormRoot } from '@angular/forms/signals';
import { ECOSYSTEMS, ecosystemSaid } from '@shared/ecosystem';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { AvailableArtefacts, NO_FILTERS } from '../available-artefacts';
import { verdictSaid } from '../verdicts';

/** The verdicts a list may be narrowed to, as the server names them. */
const VERDICTS = [
  'compliant',
  'non-compliant',
  'unevaluable',
  'pending',
  'judged-by-image',
  'attached',
] as const;

/** Narrows the list by name, tag or digest, and by repository, ecosystem, verdict and signature. */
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
      i18n-aria-label
      class="flex flex-wrap items-end gap-3"
    >
      <hlm-field class="min-w-48 flex-1">
        <label hlmFieldLabel for="artefacts-search" i18n>Search</label>
        <input
          #search
          hlmInput
          type="search"
          id="artefacts-search"
          placeholder="Name, tag or digest — press /"
          i18n-placeholder
          [formField]="filterForm.q"
        />
      </hlm-field>
      <hlm-field class="w-32">
        <label hlmFieldLabel for="artefacts-repository" i18n>Repository</label>
        <input
          hlmInput
          type="text"
          id="artefacts-repository"
          placeholder="released/app"
          i18n-placeholder
          [formField]="filterForm.repository"
        />
      </hlm-field>
      <hlm-field class="w-32">
        <label hlmFieldLabel for="artefacts-ecosystem" i18n>Ecosystem</label>
        <select hlmInput id="artefacts-ecosystem" [formField]="filterForm.ecosystem">
          <option value="" i18n>Any</option>
          @for (ecosystem of ecosystems; track ecosystem) {
            <option [value]="ecosystem">{{ named(ecosystem) }}</option>
          }
        </select>
      </hlm-field>
      <hlm-field class="w-32">
        <label hlmFieldLabel for="artefacts-verdict" i18n>Verdict</label>
        <select hlmInput id="artefacts-verdict" [formField]="filterForm.verdict">
          <option value="" i18n>Any</option>
          @for (verdict of verdicts; track verdict) {
            <option [value]="verdict">{{ said(verdict) }}</option>
          }
        </select>
      </hlm-field>
      <hlm-field class="w-32">
        <label hlmFieldLabel for="artefacts-signed" i18n>Signature</label>
        <select hlmInput id="artefacts-signed" [formField]="filterForm.signed">
          <option value="" i18n>Any</option>
          <option value="true" i18n>With a signature that verifies</option>
        </select>
      </hlm-field>
      <div class="flex gap-2">
        <button hlmBtn type="submit" i18n>Filter</button>
        <button hlmBtn variant="outline" type="button" (click)="clear()" i18n>Clear</button>
      </div>
    </form>
  `,
})
export class ArtefactFilters {
  private readonly available = inject(AvailableArtefacts);
  private readonly search = viewChild.required<ElementRef<HTMLInputElement>>('search');

  protected readonly ecosystems = ECOSYSTEMS;
  protected readonly named = ecosystemSaid;
  protected readonly verdicts = VERDICTS;
  private readonly chosen = linkedSignal(() => ({ ...this.available.filters() }));

  public readonly filterForm = form(this.chosen, () => undefined, {
    submission: { action: async (field) => this.available.filter(field().value()) },
  });

  protected said(verdict: string): string {
    return verdict === 'attached' ? $localize`Attached to an image` : verdictSaid(verdict).said;
  }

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
