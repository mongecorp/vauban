import { ChangeDetectionStrategy, Component, inject, linkedSignal } from '@angular/core';
import { form, FormField, FormRoot } from '@angular/forms/signals';
import { severitySaid } from '@shared/severity';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { FindingsRegister, NO_FILTERS } from '../findings-register';

/** Narrows the register by severity, by whether a fix is published, and to what is released. */
@Component({
  selector: 'vb-finding-filters',
  imports: [FormRoot, FormField, HlmButtonImports, HlmFieldImports, HlmInputImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form
      [formRoot]="filterForm"
      role="search"
      aria-label="Filter findings"
      i18n-aria-label
      class="flex flex-wrap items-end gap-4"
    >
      <hlm-field class="w-auto">
        <label hlmFieldLabel for="findings-severity" i18n>Severity</label>
        <select hlmInput id="findings-severity" [formField]="filterForm.severity">
          <option value="" i18n>Any</option>
          @for (severity of register.severities(); track severity) {
            <option [value]="severity">{{ severitySaid(severity) }}</option>
          }
        </select>
      </hlm-field>
      <hlm-field class="w-auto">
        <label hlmFieldLabel for="findings-fix" i18n>Fix</label>
        <select hlmInput id="findings-fix" [formField]="filterForm.fix">
          <option value="" i18n>Any</option>
          <option value="published" i18n>Published</option>
          <option value="none" i18n>None published</option>
        </select>
      </hlm-field>
      <div class="flex h-9 items-center gap-2">
        <input type="checkbox" id="findings-released" [formField]="filterForm.isReleasedOnly" />
        <label for="findings-released" class="text-sm" i18n>Released only</label>
      </div>
      <div class="flex gap-2">
        <button hlmBtn type="submit" i18n>Filter</button>
        <button hlmBtn variant="outline" type="button" (click)="clear()" i18n>Clear</button>
      </div>
    </form>
  `,
})
export class FindingFilters {
  protected readonly register = inject(FindingsRegister);
  protected readonly severitySaid = severitySaid;
  private readonly chosen = linkedSignal(() => ({ ...this.register.filters() }));

  public readonly filterForm = form(this.chosen, () => undefined, {
    submission: {
      /** Not awaited: a form still submitting ignores the next choice of filters. */
      action: async (field) => {
        void this.register.filter(field().value());
      },
    },
  });

  protected clear() {
    this.chosen.set({ ...NO_FILTERS });
    return this.register.filter(NO_FILTERS);
  }
}
