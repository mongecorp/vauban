import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { form, FormField, FormRoot, required } from '@angular/forms/signals';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmInputGroupImports } from '@spartan-ng/helm/input-group';
import { PasswordReveal } from '@shared/password-reveal';
import { PasswordReset, ResetRefusal } from '../password-reset';

/** Setting a new password by a reset link: the secret in its fragment, and a password to choose. */
@Component({
  selector: 'vb-reset-form',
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
  providers: [PasswordReset],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-col gap-6">
      @if (isSet()) {
        <div class="flex flex-col items-center gap-1 text-center">
          <h1 class="text-2xl font-bold" i18n>Your password is set</h1>
          <p class="text-muted-foreground text-sm text-balance" i18n>
            Your other sessions are signed out. Your second factors are unchanged.
          </p>
        </div>
        <a hlmBtn routerLink="/login" i18n>Sign in</a>
      } @else {
        <div class="flex flex-col items-center gap-1 text-center">
          <h1 class="text-2xl font-bold" i18n>Choose a new password</h1>
          <p class="text-muted-foreground text-sm text-balance" i18n>
            An install administrator issued this link. It works once.
          </p>
        </div>
        @if (secret) {
          <form [formRoot]="resetForm">
            <hlm-field-group>
              <hlm-field>
                <label hlmFieldLabel for="reset-password" i18n>New password (required)</label>
                <hlm-input-group>
                  <input
                    hlmInputGroupInput
                    [type]="reveal.type()"
                    id="reset-password"
                    autocomplete="new-password"
                    [formField]="resetForm.password"
                  />
                  <hlm-input-group-addon [align]="'inline-end'">
                    <vb-password-reveal #reveal [controls]="'reset-password'" />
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
              <button hlmBtn type="submit" [disabled]="resetForm().submitting()">
                @if (resetForm().submitting()) {
                  <ng-container i18n>Setting…</ng-container>
                } @else {
                  <ng-container i18n>Set the new password</ng-container>
                }
              </button>
            </hlm-field-group>
          </form>
        } @else {
          <p role="alert" class="text-sm" i18n>This link holds no password reset.</p>
        }
      }
    </div>
  `,
})
export class ResetForm {
  private readonly passwordReset = inject(PasswordReset);

  /** The link's secret: only ever in its fragment, never sent to a page server. */
  protected readonly secret = inject(ActivatedRoute).snapshot.fragment ?? '';

  protected readonly refusal = signal<ResetRefusal | undefined>(undefined);
  protected readonly isSet = signal(false);

  public readonly resetForm = form(
    signal({ password: '' }),
    (schemaPath) => {
      required(schemaPath.password, { message: $localize`A password is required.` });
    },
    {
      submission: {
        action: async (field) => {
          const refusal = await this.passwordReset.reset(this.secret, field().value().password);
          this.refusal.set(refusal);
          this.isSet.set(!refusal);
        },
      },
    },
  );
}
