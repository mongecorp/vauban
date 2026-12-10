import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { form, FormField, FormRoot } from '@angular/forms/signals';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { AuditRecords, NO_FILTERS } from '../audit-record.service';

/** The enumerated actions a decision is taken on. */
const ACTIONS = ['read', 'write', 'promote', 'administer', 'waive', 'set_policy'] as const;

/** Narrows the record by actor, action, outcome, target and time: CI volume needs all five. */
@Component({
  selector: 'vb-audit-filters',
  imports: [FormRoot, FormField, HlmButtonImports, HlmFieldImports, HlmInputImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form
      [formRoot]="filterForm"
      aria-label="Filter the record"
      class="grid grid-cols-2 items-end gap-3 lg:grid-cols-4"
    >
      <hlm-field>
        <label hlmFieldLabel for="audit-actor">Actor</label>
        <input hlmInput type="text" id="audit-actor" [formField]="filterForm.actor" />
      </hlm-field>
      <hlm-field>
        <label hlmFieldLabel for="audit-action">Action</label>
        <select hlmInput id="audit-action" [formField]="filterForm.action">
          <option value="">Any</option>
          @for (action of actions; track action) {
            <option [value]="action">{{ action }}</option>
          }
        </select>
      </hlm-field>
      <hlm-field>
        <label hlmFieldLabel for="audit-outcome">Outcome</label>
        <select hlmInput id="audit-outcome" [formField]="filterForm.outcome">
          <option value="">Any</option>
          <option value="permitted">permitted</option>
          <option value="denied">denied</option>
        </select>
      </hlm-field>
      <hlm-field>
        <label hlmFieldLabel for="audit-target">Target</label>
        <input hlmInput type="text" id="audit-target" [formField]="filterForm.target" />
      </hlm-field>
      <hlm-field>
        <label hlmFieldLabel for="audit-from">From (UTC)</label>
        <input hlmInput type="date" id="audit-from" [formField]="filterForm.from" />
      </hlm-field>
      <hlm-field>
        <label hlmFieldLabel for="audit-to">Before (UTC)</label>
        <input hlmInput type="date" id="audit-to" [formField]="filterForm.to" />
      </hlm-field>
      <div class="flex gap-2">
        <button hlmBtn type="submit">Filter</button>
        <button hlmBtn variant="outline" type="button" (click)="clear()">Clear</button>
      </div>
    </form>
  `,
})
export class AuditFilters {
  private readonly record = inject(AuditRecords);

  protected readonly actions = ACTIONS;
  private readonly chosen = signal({ ...this.record.filters() });

  public readonly filterForm = form(this.chosen, () => undefined, {
    submission: { action: async (field) => this.record.filter(field().value()) },
  });

  protected clear() {
    this.chosen.set({ ...NO_FILTERS });
    return this.record.filter(NO_FILTERS);
  }
}
