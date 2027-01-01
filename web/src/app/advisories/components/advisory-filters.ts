import { ChangeDetectionStrategy, Component, computed, inject, linkedSignal } from '@angular/core';
import { form, FormField, FormRoot } from '@angular/forms/signals';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { KnownAdvisories, NO_FILTERS } from '../known-advisories';

/** Narrows the advisories to those a name given in full finds, and to one feed's. */
@Component({
  selector: 'vb-advisory-filters',
  imports: [FormRoot, FormField, HlmButtonImports, HlmFieldImports, HlmInputImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form
      [formRoot]="filterForm"
      role="search"
      aria-label="Filter advisories"
      i18n-aria-label
      class="flex flex-wrap items-end gap-3"
    >
      <hlm-field class="min-w-48 flex-1">
        <label hlmFieldLabel for="advisories-named" i18n>CVE, advisory id or package</label>
        <input
          hlmInput
          type="search"
          id="advisories-named"
          placeholder="In full: CVE-2026-1234, openssl"
          i18n-placeholder
          [formField]="filterForm.named"
        />
      </hlm-field>
      <hlm-field class="w-44">
        <label hlmFieldLabel for="advisories-feed" i18n>Feed</label>
        <select hlmInput id="advisories-feed" [formField]="filterForm.feed">
          <option value="" i18n>Any</option>
          @for (feed of feeds(); track feed) {
            <option [value]="feed">{{ feed }}</option>
          }
        </select>
      </hlm-field>
      <div class="flex gap-2">
        <button hlmBtn type="submit" i18n>Filter</button>
        <button hlmBtn variant="outline" type="button" (click)="clear()" i18n>Clear</button>
      </div>
    </form>
  `,
})
export class AdvisoryFilters {
  private readonly known = inject(KnownAdvisories);
  private readonly chosen = linkedSignal(() => ({ ...this.known.filters() }));

  /** The feeds the server names, and the one the address asks for, so the choice shows it. */
  protected readonly feeds = computed(() => {
    const asked = this.known.filters().feed;
    const named = this.known.feeds();
    return !asked || named.includes(asked) ? named : [asked, ...named];
  });

  public readonly filterForm = form(this.chosen, () => undefined, {
    submission: {
      /** Not awaited: a form still submitting ignores the next choice of filters. */
      action: async (field) => {
        void this.known.filter(field().value());
      },
    },
  });

  protected clear() {
    this.chosen.set({ ...NO_FILTERS });
    return this.known.filter(NO_FILTERS);
  }
}
