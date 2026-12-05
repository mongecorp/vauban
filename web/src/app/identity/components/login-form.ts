import { ChangeDetectionStrategy, Component, computed, inject, input, signal } from '@angular/core';
import { form, FormField, FormRoot, required } from '@angular/forms/signals';
import { RouterLink } from '@angular/router';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { SecondStep } from '../second-step.service';
import { SignIn } from '../sign-in.service';
import { SecondStepForm } from './second-step-form';

@Component({
  selector: 'vb-login-form',
  imports: [
    FormRoot,
    FormField,
    RouterLink,
    SecondStepForm,
    HlmFieldImports,
    HlmInputImports,
    HlmButtonImports,
  ],
  providers: [SignIn, SecondStep],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (secondStep.due()) {
      <vb-second-step-form [returnTo]="returnTo()" />
    } @else if (signIn.pending(); as pending) {
      <hlm-field-group>
        <div class="flex flex-col items-center gap-1 text-center">
          <h1 class="text-2xl font-bold">Finish signing in</h1>
          <p class="text-muted-foreground text-sm text-balance">{{ pending.detail }}</p>
        </div>
        <hlm-field>
          <button hlmBtn variant="outline" type="button" (click)="signIn.signOut()">
            Sign out
          </button>
        </hlm-field>
      </hlm-field-group>
    } @else {
      <form [formRoot]="form">
        <hlm-field-group>
          <div class="flex flex-col items-center gap-1 text-center">
            <h1 class="text-2xl font-bold">Login to your account</h1>
            <p class="text-muted-foreground text-sm text-balance">
              Enter your name and password to login to your account
            </p>
          </div>
          @if (hasSessionEnded()) {
            <p role="status" class="bg-muted rounded-md p-3 text-sm">
              Your session ended. Sign in again to return where you were.
            </p>
          }
          @if (refusal(); as refusal) {
            <p role="alert" class="bg-destructive/10 text-destructive rounded-md p-3 text-sm">
              {{ refusal }}
            </p>
          }
          <hlm-field>
            <label hlmFieldLabel for="name">Name (required)</label>
            <input hlmInput type="text" id="name" autocomplete="username" [formField]="form.name" />
            @if (form.name().touched()) {
              @for (error of form.name().errors(); track error) {
                <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
              }
            }
          </hlm-field>
          <hlm-field>
            <div class="flex items-center">
              <label hlmFieldLabel for="password">Password (required)</label>
              <a
                hlmFieldDescription
                class="ml-auto text-sm underline-offset-4 hover:underline"
                routerLink="."
              >
                Forgot password?
              </a>
            </div>
            <input
              hlmInput
              type="password"
              id="password"
              autocomplete="current-password"
              [formField]="form.password"
            />
            @if (form.password().touched()) {
              @for (error of form.password().errors(); track error) {
                <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
              }
            }
          </hlm-field>
          <hlm-field>
            <button hlmBtn type="submit" [disabled]="form().submitting()">
              {{ form().submitting() ? 'Signing in…' : 'Login' }}
            </button>
          </hlm-field>
          @if (signIn.withProvider(); as withProvider) {
            <hlm-field-separator>Or continue with</hlm-field-separator>
            <hlm-field>
              <button hlmBtn variant="outline" type="button" (click)="signIn.follow(withProvider)">
                Sign in with your identity provider
              </button>
            </hlm-field>
          }
          @if (signIn.isSignUpOffered()) {
            <hlm-field>
              <p hlmFieldDescription class="text-center">
                Don't have an account?
                <a routerLink="/signup">Sign up</a>
              </p>
            </hlm-field>
          }
        </hlm-field-group>
      </form>
    }
  `,
})
export class LoginForm {
  protected readonly signIn = inject(SignIn);
  protected readonly secondStep = inject(SecondStep);

  /** The problem type a refused sign-in came back with. */
  public readonly problem = input<string>();

  /** The URL the person was on before signing in was asked of them. */
  public readonly returnTo = input<string>(undefined, { alias: 'return' });

  /** `ended` when the session ended under the person. */
  public readonly sessionNotice = input<string>(undefined, { alias: 'session' });

  protected readonly hasSessionEnded = computed(() => this.sessionNotice() === 'ended');

  private readonly refused = signal<string | undefined>(undefined);

  protected readonly refusal = computed(
    () => this.refused() ?? this.secondStep.ended() ?? this.signIn.refusal(this.problem()),
  );

  protected readonly _model = signal({
    name: '',
    password: '',
  });

  public readonly form = form(
    this._model,
    (schemaPath) => {
      required(schemaPath.name, { message: 'Name is required.' });
      required(schemaPath.password, { message: 'Password is required.' });
    },
    {
      submission: {
        action: async () => {
          this.refused.set(await this.signIn.submit(this._model(), this.returnTo()));
        },
      },
    },
  );
}
