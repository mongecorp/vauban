import { ChangeDetectionStrategy, Component, input, output, signal } from '@angular/core';
import { form, FormField, FormRoot, pattern, required } from '@angular/forms/signals';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';
import { FitsTheWindow, StaysInView } from '@shared/dialog-fit';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmInputGroupImports } from '@spartan-ng/helm/input-group';
import { ProofAsked, Proving } from '@core/fresh-proof/fresh-proof';
import { PasswordReveal } from './password-reveal';
import { Sending } from './sending';

/** Asks for a fresh proof of the second factor while the server holds a change for one. */
@Component({
  selector: 'vb-fresh-proof-dialog',
  imports: [
    FitsTheWindow,
    StaysInView,
    FormRoot,
    FormField,
    HlmButtonImports,
    HlmDialogImports,
    HlmFieldImports,
    HlmInputImports,
    HlmInputGroupImports,
    PasswordReveal,
    Sending,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <hlm-dialog [state]="asked() ? 'open' : 'closed'" (closed)="cancelled.emit()">
      <ng-template hlmDialogPortal>
        @if (asked(); as asked) {
          <hlm-dialog-content [showCloseButton]="false" vbFitsTheWindow>
            <hlm-dialog-header>
              <h2 hlmDialogTitle i18n>Prove it is you</h2>
              <p hlmDialogDescription>{{ asked.change }}</p>
              <p hlmDialogDescription>{{ asked.refusal.detail }}</p>
            </hlm-dialog-header>
            @if (asked.refusal.affordances.proveWithTotp) {
              <form [formRoot]="codeForm" class="flex flex-col gap-3">
                <hlm-field>
                  <label hlmFieldLabel for="proof-code" i18n>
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
                <button hlmBtn type="submit" [vbSending]="!!proving()">
                  @if (proving() === 'typed') {
                    <ng-container i18n="@@proof.confirming">Confirming…</ng-container>
                  } @else {
                    <ng-container i18n>Confirm</ng-container>
                  }
                </button>
              </form>
            }
            @if (asked.refusal.affordances.proveWithPassword) {
              <form [formRoot]="passwordForm" class="flex flex-col gap-3">
                <hlm-field>
                  <label hlmFieldLabel for="proof-password" i18n>Your password (required)</label>
                  <hlm-input-group>
                    <input
                      hlmInputGroupInput
                      [type]="reveal.type()"
                      id="proof-password"
                      autocomplete="current-password"
                      [formField]="passwordForm.password"
                    />
                    <hlm-input-group-addon [align]="'inline-end'">
                      <vb-password-reveal #reveal [controls]="'proof-password'" />
                    </hlm-input-group-addon>
                  </hlm-input-group>
                  @if (passwordForm.password().touched()) {
                    @for (error of passwordForm.password().errors(); track error) {
                      <hlm-field-error [validator]="error.kind">{{
                        error.message
                      }}</hlm-field-error>
                    }
                  }
                </hlm-field>
                <button hlmBtn type="submit" [vbSending]="!!proving()">
                  @if (proving() === 'typed') {
                    <ng-container i18n="@@proof.confirming">Confirming…</ng-container>
                  } @else {
                    <ng-container i18n>Confirm</ng-container>
                  }
                </button>
              </form>
            }
            @if (asked.refusal.affordances.proveWithPasskey) {
              <button
                hlmBtn
                variant="outline"
                type="button"
                [vbSending]="!!proving()"
                (click)="passkey.emit()"
              >
                @if (proving() === 'passkey') {
                  <ng-container i18n="@@proof.waiting-for-passkey"
                    >Waiting for your passkey…</ng-container
                  >
                } @else {
                  <ng-container i18n>Use a passkey</ng-container>
                }
              </button>
            }
            @if (refusal(); as refusal) {
              <p role="alert" class="text-destructive text-sm">{{ refusal }}</p>
            }
            <hlm-dialog-footer vbStaysInView>
              <button hlmBtn variant="ghost" type="button" (click)="cancelled.emit()" i18n>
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
  /** The change held, while the server asks for a proof. */
  public readonly asked = input<ProofAsked | undefined>();
  /** Why the last proof was refused. */
  public readonly refusal = input<string | undefined>();
  /** The proof on its way, if one is. */
  public readonly proving = input<Proving | undefined>();
  /** A code typed to prove the second factor. */
  public readonly code = output<string>();
  /** The password of a principal holding no second factor, typed to prove the session. */
  public readonly password = output<string>();
  public readonly passkey = output<void>();
  public readonly cancelled = output<void>();

  public readonly codeForm = form(
    signal({ code: '' }),
    (schemaPath) => {
      required(schemaPath.code, { message: $localize`A code is required.` });
      pattern(schemaPath.code, /^\d{6}$/, { message: $localize`The code is six digits.` });
    },
    {
      submission: {
        action: async (field) => {
          this.code.emit(field().value().code);
        },
      },
    },
  );

  public readonly passwordForm = form(
    signal({ password: '' }),
    (schemaPath) => {
      required(schemaPath.password, { message: $localize`Your password is required.` });
    },
    {
      submission: {
        action: async (field) => {
          this.password.emit(field().value().password);
        },
      },
    },
  );
}
