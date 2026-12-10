import { ChangeDetectionStrategy, Component, signal } from '@angular/core';
import {
  email,
  form,
  FormField,
  FormRoot,
  minLength,
  required,
  validate,
} from '@angular/forms/signals';
import { RouterLink } from '@angular/router';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { remixGithubFill } from '@ng-icons/remixicon';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';

@Component({
  selector: 'vb-signup-form',
  imports: [
    FormRoot,
    FormField,
    RouterLink,
    HlmFieldImports,
    HlmInputImports,
    HlmButtonImports,
    NgIcon,
  ],
  providers: [provideIcons({ remixGithubFill })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form [formRoot]="form">
      <hlm-field-group>
        <div class="flex flex-col items-center gap-1 text-center">
          <h1 class="text-2xl font-bold" i18n>Create your account</h1>
          <p class="text-muted-foreground text-sm text-balance" i18n>
            Fill in the form below to create your account
          </p>
        </div>
        <hlm-field>
          <label hlmFieldLabel for="name" i18n>Full Name</label>
          <input
            hlmInput
            type="text"
            id="name"
            placeholder="John Doe"
            i18n-placeholder
            [formField]="form.name"
          />
          @for (error of form.name().errors(); track error) {
            <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
          }
        </hlm-field>
        <hlm-field>
          <label hlmFieldLabel for="email" i18n>Email</label>
          <input
            hlmInput
            type="email"
            id="email"
            placeholder="you@example.com"
            i18n-placeholder
            [formField]="form.email"
          />
          @if (!(form.email().touched() && form.email().invalid())) {
            <hlm-field-description i18n>
              We'll use this to contact you. We will not share your email with anyone else.
            </hlm-field-description>
          }
          @for (error of form.email().errors(); track error) {
            <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
          }
        </hlm-field>
        <hlm-field>
          <label hlmFieldLabel for="password" i18n>Password</label>
          <input hlmInput type="password" id="password" [formField]="form.password" />
          @if (!(form.password().touched() && form.password().invalid())) {
            <hlm-field-description i18n>Must be at least 8 characters long.</hlm-field-description>
          }
          @for (error of form.password().errors(); track error) {
            <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
          }
        </hlm-field>
        <hlm-field>
          <label hlmFieldLabel for="confirmPassword" i18n>Confirm Password</label>
          <input hlmInput type="password" id="confirmPassword" [formField]="form.confirmPassword" />
          @if (!(form.confirmPassword().touched() && form.confirmPassword().invalid())) {
            <hlm-field-description i18n>Please confirm your password.</hlm-field-description>
          }
          @if (form.confirmPassword().touched() && form.confirmPassword().invalid()) {
            @for (error of form.confirmPassword().errors(); track error) {
              <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
            }
          }
        </hlm-field>
        <hlm-field>
          <button hlmBtn type="submit" [disabled]="form().submitting()" i18n>Create Account</button>
        </hlm-field>
        <hlm-field-separator i18n>Or continue with</hlm-field-separator>
        <hlm-field>
          <button hlmBtn variant="outline" type="button" i18n>
            <ng-icon name="remixGithubFill" class="text-xl" />
            Sign in with GitHub
          </button>
          <p hlmFieldDescription class="text-center" i18n>
            Already have an account?
            <a routerLink="/login">Sign in</a>
          </p>
        </hlm-field>
      </hlm-field-group>
    </form>
  `,
})
export class SignupForm {
  protected readonly _model = signal({
    name: '',
    email: '',
    password: '',
    confirmPassword: '',
  });

  public readonly form = form(
    this._model,
    (schemaPath) => {
      required(schemaPath.name, { message: $localize`Name is required.` });
      required(schemaPath.email, { message: $localize`Email is required.` });
      email(schemaPath.email, { message: $localize`Enter a valid email address.` });
      required(schemaPath.password, { message: $localize`Password is required.` });
      minLength(schemaPath.password, 8, {
        message: 'Password must be at least 8 characters long.',
      });
      required(schemaPath.confirmPassword, {
        message: $localize`Confirming your password is required.`,
      });

      validate(schemaPath.confirmPassword, ({ value, valueOf, stateOf }) => {
        if (value() === '') return null;
        if (!stateOf(schemaPath.password).touched()) return null;
        if (value() !== valueOf(schemaPath.password)) {
          return {
            kind: 'passwordMismatch',
            message: $localize`Passwords must match.`,
          };
        }
        return null;
      });
    },
    {
      submission: {
        action: async () => {
          const model = this._model();
          console.log(model);
        },
      },
    },
  );
}
