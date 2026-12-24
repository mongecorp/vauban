import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  input,
  signal,
  viewChild,
} from '@angular/core';
import { form, FormField, FormRoot, required } from '@angular/forms/signals';
import { RouterLink } from '@angular/router';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmInputGroupImports } from '@spartan-ng/helm/input-group';
import { PasswordReveal } from '@shared/password-reveal';
import { Sending } from '@shared/sending';
import { Enrolment } from '../enrolment.service';
import { SecondStep } from '../second-step.service';
import { SignIn } from '../sign-in.service';
import { EnrolmentForm } from './enrolment-form';
import { SecondStepForm } from './second-step-form';

@Component({
  selector: 'vb-login-form',
  imports: [
    FormRoot,
    FormField,
    RouterLink,
    SecondStepForm,
    EnrolmentForm,
    HlmFieldImports,
    HlmInputImports,
    HlmInputGroupImports,
    PasswordReveal,
    HlmButtonImports,
    Sending,
  ],
  providers: [SignIn, SecondStep, Enrolment],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (secondStep.due()) {
      <vb-second-step-form [returnTo]="returnTo()" />
    } @else if (enrolment.due()) {
      <vb-enrolment-form [returnTo]="returnTo()" />
    } @else {
      <form [formRoot]="form">
        <hlm-field-group>
          <div class="flex flex-col items-center gap-1 text-center">
            <h1 class="text-2xl font-bold" i18n>Sign in to your account</h1>
            <p class="text-muted-foreground text-sm text-balance" i18n>
              Enter your name and password to sign in to your account
            </p>
          </div>
          @if (hasSessionEnded()) {
            <p role="status" class="bg-muted rounded-md p-3 text-sm" i18n>
              Your session ended. Sign in again to return where you were.
            </p>
          }
          @if (refusal(); as refusal) {
            <p role="alert" class="bg-destructive/10 text-destructive rounded-md p-3 text-sm">
              {{ refusal }}
            </p>
          }
          <hlm-field>
            <label hlmFieldLabel for="name" i18n>Name (required)</label>
            <input
              #name
              hlmInput
              type="text"
              id="name"
              autocomplete="username"
              [formField]="form.name"
            />
            @if (form.name().touched()) {
              @for (error of form.name().errors(); track error) {
                <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
              }
            }
          </hlm-field>
          <hlm-field>
            <label hlmFieldLabel for="password" i18n>Password (required)</label>
            <hlm-input-group>
              <input
                hlmInputGroupInput
                [type]="reveal.type()"
                id="password"
                autocomplete="current-password"
                [formField]="form.password"
              />
              <hlm-input-group-addon [align]="'inline-end'">
                <vb-password-reveal #reveal [controls]="'password'" />
              </hlm-input-group-addon>
            </hlm-input-group>
            @if (form.password().touched()) {
              @for (error of form.password().errors(); track error) {
                <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
              }
            }
          </hlm-field>
          <hlm-field>
            <button hlmBtn type="submit" [vbSending]="form().submitting()">
              @if (form().submitting()) {
                <ng-container i18n>Signing in…</ng-container>
              } @else {
                <ng-container i18n>Sign in</ng-container>
              }
            </button>
          </hlm-field>
          @if (signIn.withProvider(); as withProvider) {
            <hlm-field-separator i18n>Or continue with</hlm-field-separator>
            <hlm-field>
              <button
                hlmBtn
                variant="outline"
                type="button"
                (click)="signIn.follow(withProvider)"
                i18n
              >
                Sign in with your identity provider
              </button>
            </hlm-field>
          }
          @if (signIn.isResetOffered()) {
            <hlm-field>
              <p hlmFieldDescription class="text-center" i18n>
                Forgot your password? Ask an install administrator for a reset link.
              </p>
            </hlm-field>
          }
          @if (signIn.isSignUpOffered()) {
            <hlm-field>
              <p hlmFieldDescription class="text-center" i18n>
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
  protected readonly enrolment = inject(Enrolment);
  private readonly name = viewChild<ElementRef<HTMLInputElement>>('name');

  constructor() {
    afterNextRender(() => this.name()?.nativeElement.focus());
  }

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
      required(schemaPath.name, { message: $localize`Name is required.` });
      required(schemaPath.password, { message: $localize`Password is required.` });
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
