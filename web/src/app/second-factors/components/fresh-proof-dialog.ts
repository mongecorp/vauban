import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { form, FormField, FormRoot, pattern, required } from '@angular/forms/signals';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { OwnFactors } from '../own-factors.service';

/** Asks for a fresh proof of the second factor when the server holds a change for one. */
@Component({
  selector: 'vb-fresh-proof-dialog',
  imports: [
    FormRoot,
    FormField,
    HlmButtonImports,
    HlmDialogImports,
    HlmFieldImports,
    HlmInputImports,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <hlm-dialog [state]="own.proofAsked() ? 'open' : 'closed'" (closed)="own.cancelProof()">
      <ng-template hlmDialogPortal>
        @if (own.proofAsked(); as asked) {
          <hlm-dialog-content [showCloseButton]="false">
            <hlm-dialog-header>
              <h2 hlmDialogTitle>Prove it is you</h2>
              <p hlmDialogDescription>{{ asked.change }}</p>
              <p hlmDialogDescription>{{ asked.refusal.detail }}</p>
            </hlm-dialog-header>
            @if (asked.refusal.affordances.proveWithTotp) {
              <form [formRoot]="codeForm" class="flex flex-col gap-3">
                <hlm-field>
                  <label hlmFieldLabel for="proof-code">
                    Code from your authenticator app (required)
                  </label>
                  <input
                    hlmInput
                    type="text"
                    id="proof-code"
                    inputmode="numeric"
                    autocomplete="one-time-code"
                    [formField]="codeForm.code"
                  />
                  @if (codeForm.code().touched()) {
                    @for (error of codeForm.code().errors(); track error) {
                      <hlm-field-error [validator]="error.kind">{{
                        error.message
                      }}</hlm-field-error>
                    }
                  }
                </hlm-field>
                <button hlmBtn type="submit" [disabled]="codeForm().submitting()">Confirm</button>
              </form>
            }
            @if (asked.refusal.affordances.proveWithPasskey) {
              <button hlmBtn variant="outline" type="button" (click)="own.proveWithPasskey()">
                Use a passkey
              </button>
            }
            @if (own.proofRefusal(); as refusal) {
              <p role="alert" class="text-destructive text-sm">{{ refusal }}</p>
            }
            <hlm-dialog-footer>
              <button hlmBtn variant="ghost" type="button" (click)="own.cancelProof()">
                Cancel
              </button>
            </hlm-dialog-footer>
          </hlm-dialog-content>
        }
      </ng-template>
    </hlm-dialog>
  `,
})
export class FreshProofDialog {
  protected readonly own = inject(OwnFactors);

  public readonly codeForm = form(
    signal({ code: '' }),
    (schemaPath) => {
      required(schemaPath.code, { message: 'A code is required.' });
      pattern(schemaPath.code, /^\d{6}$/, { message: 'The code is six digits.' });
    },
    {
      submission: {
        action: async (field) => {
          await this.own.proveWithCode(field().value().code);
        },
      },
    },
  );
}
