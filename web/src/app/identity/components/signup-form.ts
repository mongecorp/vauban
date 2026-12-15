import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { form, FormField, FormRoot, required } from '@angular/forms/signals';
import { RouterLink } from '@angular/router';
import { PasswordReveal } from '@shared/password-reveal';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmInputGroupImports } from '@spartan-ng/helm/input-group';
import { SignUpRefusal, SignUpRequest } from '../sign-up-request';

/** Asking for an account: a name and a password, filed for an administrator to approve. */
@Component({
  selector: 'vb-signup-form',
  imports: [
    FormRoot,
    FormField,
    RouterLink,
    HlmButtonImports,
    HlmFieldImports,
    HlmInputImports,
    HlmInputGroupImports,
    PasswordReveal,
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
                [formField]="signUpForm.name"
              />
            </hlm-field>
            <hlm-field>
              <label hlmFieldLabel for="sign-up-password" i18n>Choose a password (required)</label>
              <hlm-input-group>
                <input
                  hlmInputGroupInput
                  [type]="reveal.type()"
                  id="sign-up-password"
                  autocomplete="new-password"
                  [formField]="signUpForm.password"
                />
                <hlm-input-group-addon [align]="'inline-end'">
                  <vb-password-reveal #reveal [controls]="'sign-up-password'" />
                </hlm-input-group-addon>
              </hlm-input-group>
              <hlm-field-description i18n>
                At least 15 characters; a few words you will remember work well.
              </hlm-field-description>
            </hlm-field>
            @if (refusal(); as refusal) {
              <div role="alert" class="text-destructive flex flex-col gap-1 text-sm">
                <p>{{ refusal.detail }}</p>
                @for (suggestion of refusal.suggestions; track suggestion) {
                  <p>{{ suggestion }}</p>
                }
              </div>
            }
            <button hlmBtn type="submit" [disabled]="signUpForm().submitting()">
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
}
