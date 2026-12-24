import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { FieldTree, FormField } from '@angular/forms/signals';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';

/** The first code an authenticator app shows, with why the server refused it beside it. */
@Component({
  selector: 'vb-first-code-field',
  imports: [FormField, HlmFieldImports, HlmInputImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'block' },
  template: `
    <hlm-field>
      <label hlmFieldLabel [for]="fieldId()" i18n
        >Code from your authenticator app (required)</label
      >
      <input
        hlmInput
        type="text"
        [id]="fieldId()"
        inputmode="numeric"
        autocomplete="one-time-code"
        [formField]="code()"
        [aria-describedby]="refusal() ? fieldId() + '-refusal' : null"
        [aria-invalid]="refusal() ? 'true' : null"
      />
      @if (code()().touched()) {
        @for (error of code()().errors(); track error) {
          <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
        }
      }
      @if (refusal(); as refusal) {
        <p [id]="fieldId() + '-refusal'" role="alert" class="text-destructive text-sm">
          {{ refusal }}
        </p>
      }
    </hlm-field>
  `,
})
export class FirstCodeField {
  public readonly code = input.required<FieldTree<string>>();
  public readonly fieldId = input.required<string>();
  public readonly refusal = input<string>();
}
