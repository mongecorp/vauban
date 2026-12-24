import { NgTemplateOutlet } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { form, FormField, FormRoot, required } from '@angular/forms/signals';
import { RouterLink } from '@angular/router';
import { PasswordReveal } from '@shared/password-reveal';
import { Sending } from '@shared/sending';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmInputGroupImports } from '@spartan-ng/helm/input-group';
import { RefusedField, SignUpRefusal, SignUpRequest } from '../sign-up-request';

/** Asking for an account: a name and a password, filed for an administrator to approve. */
@Component({
  selector: 'vb-signup-form',
  imports: [
    FormRoot,
    FormField,
    NgTemplateOutlet,
    RouterLink,
    HlmButtonImports,
    HlmFieldImports,
    HlmInputImports,
    HlmInputGroupImports,
    PasswordReveal,
    Sending,
  ],
  providers: [SignUpRequest],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-col gap-6">
      <div class="flex flex-col items-center gap-1 text-center">
        <h1 class="text-2xl font-bold" i18n>Ask for an account</h1>
        <p class="text-muted-foreground text-sm text-balance" i18n>
          An administrator approves each request before you can sign in.
        </p>
      </div>
      @if (isFiled()) {
        <p role="status" class="text-sm" i18n>
          Your request is filed. An administrator approves it before you can sign in.
        </p>
      } @else if (request.isOffered()) {
        <form [formRoot]="signUpForm">
          <hlm-field-group>
            <hlm-field>
              <label hlmFieldLabel for="sign-up-name" i18n>Name (required)</label>
              <input
                hlmInput
                type="text"
                id="sign-up-name"
                autocomplete="username"
                [aria-describedby]="
                  nameRefusal() ? 'sign-up-name-rule sign-up-name-refusal' : 'sign-up-name-rule'
                "
                [aria-invalid]="nameRefusal() ? 'true' : null"
                [formField]="signUpForm.name"
              />
              <p hlmFieldDescription id="sign-up-name-rule" i18n>
                Lowercase letters, digits, dots, underscores and hyphens, starting with a letter or
                a digit.
              </p>
              @if (nameRefusal(); as refusal) {
                <ng-container
                  *ngTemplateOutlet="
                    refused;
                    context: { $implicit: refusal, id: 'sign-up-name-refusal' }
                  "
                />
              }
            </hlm-field>
            <hlm-field>
              <label hlmFieldLabel for="sign-up-password" i18n>Choose a password (required)</label>
              <hlm-input-group>
                <input
                  hlmInputGroupInput
                  [type]="reveal.type()"
                  id="sign-up-password"
                  autocomplete="new-password"
                  [aria-describedby]="
                    passwordRefusal()
                      ? 'sign-up-password-rule sign-up-password-refusal'
                      : 'sign-up-password-rule'
                  "
                  [aria-invalid]="passwordRefusal() ? 'true' : null"
                  [formField]="signUpForm.password"
                />
                <hlm-input-group-addon [align]="'inline-end'">
                  <vb-password-reveal #reveal [controls]="'sign-up-password'" />
                </hlm-input-group-addon>
              </hlm-input-group>
              <p hlmFieldDescription id="sign-up-password-rule" i18n>
                At least 15 characters; a few words you will remember work well.
              </p>
              @if (passwordRefusal(); as refusal) {
                <ng-container
                  *ngTemplateOutlet="
                    refused;
                    context: { $implicit: refusal, id: 'sign-up-password-refusal' }
                  "
                />
              }
            </hlm-field>
            @if (formRefusal(); as refusal) {
              <ng-container
                *ngTemplateOutlet="refused; context: { $implicit: refusal, id: 'sign-up-refusal' }"
              />
            }
            <button hlmBtn type="submit" [vbSending]="signUpForm().submitting()">
              @if (signUpForm().submitting()) {
                <ng-container i18n>Asking…</ng-container>
              } @else {
                <ng-container i18n>Ask for an account</ng-container>
              }
            </button>
          </hlm-field-group>
        </form>
      } @else {
        <p class="text-sm" i18n>Sign-up is not open on this install.</p>
      }
      <ng-template #refused let-refusal let-id="id">
        <div [id]="id" role="alert" class="text-destructive flex flex-col gap-1 text-sm">
          <p>{{ refusal.detail }}</p>
          @for (suggestion of refusal.suggestions; track suggestion) {
            <p>{{ suggestion }}</p>
          }
        </div>
      </ng-template>
      <p class="text-muted-foreground text-center text-sm" i18n>
        Already have an account?
        <a routerLink="/login" class="underline underline-offset-4">Sign in</a>
      </p>
    </div>
  `,
})
export class SignupForm {
  protected readonly request = inject(SignUpRequest);
  protected readonly refusal = signal<SignUpRefusal | undefined>(undefined);
  protected readonly isFiled = signal(false);
  protected readonly nameRefusal = computed(() => this.refusedAbout('name'));
  protected readonly passwordRefusal = computed(() => this.refusedAbout('password'));
  protected readonly formRefusal = computed(() => {
    const refusal = this.refusal();
    return refusal?.field ? undefined : refusal;
  });

  public readonly signUpForm = form(
    signal({ name: '', password: '' }),
    (schemaPath) => {
      required(schemaPath.name, { message: $localize`A name is required.` });
      required(schemaPath.password, { message: $localize`A password is required.` });
    },
    {
      submission: {
        action: async (field) => {
          const { name, password } = field().value();
          const refusal = await this.request.file(name, password);
          this.refusal.set(refusal);
          this.isFiled.set(refusal === undefined);
        },
      },
    },
  );

  private refusedAbout(field: RefusedField): SignUpRefusal | undefined {
    const refusal = this.refusal();
    return refusal?.field === field ? refusal : undefined;
  }
}
