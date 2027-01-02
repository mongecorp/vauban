import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  inject,
  input,
  signal,
} from '@angular/core';
import { form, FormField, FormRoot, pattern, required } from '@angular/forms/signals';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { SecondStep } from '../second-step.service';
import { InFlight, Sending } from '@shared/sending';

@Component({
  selector: 'vb-second-step-form',
  imports: [FormRoot, FormField, HlmFieldImports, HlmInputImports, HlmButtonImports, Sending],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (secondStep.due(); as due) {
      <hlm-field-group>
        <div class="flex flex-col gap-2">
          <h1 class="page-title" i18n>Finish signing in</h1>
          <p class="text-muted-foreground text-sm">{{ due.detail }}</p>
        </div>
        @if (due.affordances.verifyTotp; as verifyTotp) {
          <form [formRoot]="codeForm">
            <hlm-field>
              <label hlmFieldLabel for="code" i18n
                >Code from your authenticator app (required)</label
              >
              <input
                hlmInput
                type="text"
                id="code"
                inputmode="numeric"
                autocomplete="one-time-code"
                [formField]="codeForm.code"
                [aria-describedby]="codeRefusal() ? 'code-refusal' : null"
              />
              @if (codeForm.code().touched()) {
                @for (error of codeForm.code().errors(); track error) {
                  <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
                }
              }
              @if (codeRefusal(); as refusal) {
                <p id="code-refusal" role="alert" class="text-destructive text-sm">{{ refusal }}</p>
              }
            </hlm-field>
            <hlm-field class="mt-4">
              <button hlmBtn type="submit" [vbSending]="codeForm().submitting()">
                @if (codeForm().submitting()) {
                  <ng-container i18n>Verifying…</ng-container>
                } @else {
                  <ng-container i18n>Verify</ng-container>
                }
              </button>
            </hlm-field>
          </form>
        }
        @if (due.affordances.usePasskey; as usePasskey) {
          <hlm-field>
            <button
              hlmBtn
              variant="outline"
              type="button"
              [vbSending]="isAskingThePasskey()"
              (click)="proveWithPasskey(usePasskey)"
            >
              @if (isAskingThePasskey()) {
                <ng-container i18n>Waiting for your passkey…</ng-container>
              } @else {
                <ng-container i18n>Use a passkey</ng-container>
              }
            </button>
            @if (passkeyRefusal(); as refusal) {
              <p role="alert" class="text-destructive text-sm">{{ refusal }}</p>
            }
          </hlm-field>
        }
        <hlm-field-separator i18n>Or</hlm-field-separator>
        <form [formRoot]="recoveryForm">
          <hlm-field>
            <label hlmFieldLabel for="recovery-code" i18n>Recovery code (required)</label>
            <input
              hlmInput
              type="text"
              id="recovery-code"
              autocomplete="off"
              [formField]="recoveryForm.code"
              [aria-describedby]="recoveryRefusal() ? 'recovery-code-refusal' : null"
            />
            @if (recoveryForm.code().touched()) {
              @for (error of recoveryForm.code().errors(); track error) {
                <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
              }
            }
            @if (recoveryRefusal(); as refusal) {
              <p id="recovery-code-refusal" role="alert" class="text-destructive text-sm">
                {{ refusal }}
              </p>
            }
          </hlm-field>
          <hlm-field class="mt-4">
            <button
              hlmBtn
              variant="outline"
              type="submit"
              [vbSending]="recoveryForm().submitting()"
            >
              @if (recoveryForm().submitting()) {
                <ng-container i18n>Checking…</ng-container>
              } @else {
                <ng-container i18n>Use recovery code</ng-container>
              }
            </button>
          </hlm-field>
        </form>
        <hlm-field>
          <button
            hlmBtn
            variant="ghost"
            type="button"
            [vbSending]="inFlight.has('sign-out')"
            (click)="inFlight.once('sign-out', () => secondStep.signOut())"
            i18n
          >
            Sign out
          </button>
        </hlm-field>
      </hlm-field-group>
    }
  `,
})
export class SecondStepForm {
  protected readonly secondStep = inject(SecondStep);
  protected readonly inFlight = new InFlight();
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);

  constructor() {
    afterNextRender(() =>
      this.host.nativeElement.querySelector<HTMLElement>('input, button')?.focus(),
    );
  }

  /** The URL the person was on before signing in was asked of them. */
  public readonly returnTo = input<string>();

  protected readonly codeRefusal = signal<string | undefined>(undefined);
  protected readonly recoveryRefusal = signal<string | undefined>(undefined);
  protected readonly passkeyRefusal = signal<string | undefined>(undefined);
  protected readonly isAskingThePasskey = signal(false);

  public readonly codeForm = form(
    signal({ code: '' }),
    (schemaPath) => {
      required(schemaPath.code, { message: $localize`A code is required.` });
      pattern(schemaPath.code, /^\d{6}$/, { message: $localize`The code is six digits.` });
    },
    {
      submission: {
        action: async (field) => {
          const offered = this.secondStep.due()?.affordances.verifyTotp;
          if (offered) {
            this.codeRefusal.set(
              await this.secondStep.prove(offered, field().value(), this.returnTo()),
            );
          }
        },
      },
    },
  );

  public readonly recoveryForm = form(
    signal({ code: '' }),
    (schemaPath) => {
      required(schemaPath.code, { message: $localize`A recovery code is required.` });
    },
    {
      submission: {
        action: async (field) => {
          const offered = this.secondStep.due()?.affordances.useRecoveryCode;
          if (offered) {
            this.recoveryRefusal.set(
              await this.secondStep.prove(offered, field().value(), this.returnTo()),
            );
          }
        },
      },
    },
  );

  protected async proveWithPasskey(offered: Parameters<SecondStep['proveWithPasskey']>[0]) {
    if (this.isAskingThePasskey()) {
      return;
    }
    this.isAskingThePasskey.set(true);
    this.passkeyRefusal.set(await this.secondStep.proveWithPasskey(offered, this.returnTo()));
    this.isAskingThePasskey.set(false);
  }
}
