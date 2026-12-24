import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  inject,
  Injector,
  OnInit,
  signal,
  viewChild,
} from '@angular/core';
import { form, FormField, FormRoot, required } from '@angular/forms/signals';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmInputGroupImports } from '@spartan-ng/helm/input-group';
import { PasswordReveal } from '@shared/password-reveal';
import { Sending } from '@shared/sending';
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
    Sending,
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
        @if (!secret || isNoLongerWorking()) {
          <h1 class="text-center text-2xl font-bold" i18n>Password reset</h1>
          @if (!secret) {
            <p role="alert" class="text-sm" i18n>This link holds no password reset.</p>
          } @else {
            <p role="alert" class="text-sm">{{ refusal()?.detail }}</p>
          }
          <a #signIn hlmBtn routerLink="/login" i18n>Sign in</a>
        } @else {
          <div class="flex flex-col items-center gap-1 text-center">
            <h1 class="text-2xl font-bold" i18n>Choose a new password</h1>
            <p class="text-muted-foreground text-sm text-balance" i18n>
              An install administrator issued this link. It works once.
            </p>
          </div>
          <form [formRoot]="resetForm">
            <hlm-field-group>
              @if (name(); as name) {
                <p class="text-center text-sm" i18n>For {{ name }}.</p>
                <input
                  type="text"
                  class="sr-only"
                  autocomplete="username"
                  tabindex="-1"
                  aria-hidden="true"
                  readonly
                  [value]="name"
                />
              }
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
              <button hlmBtn type="submit" [vbSending]="resetForm().submitting()">
                @if (resetForm().submitting()) {
                  <ng-container i18n>Setting…</ng-container>
                } @else {
                  <ng-container i18n>Set the new password</ng-container>
                }
              </button>
            </hlm-field-group>
          </form>
        }
      }
    </div>
  `,
})
export class ResetForm implements OnInit {
  private readonly passwordReset = inject(PasswordReset);
  private readonly injector = inject(Injector);
  /** Where focus goes once the form gives way to it. */
  private readonly signIn = viewChild<ElementRef<HTMLAnchorElement>>('signIn');

  /** The link's secret: only ever in its fragment, never sent to a page server. */
  protected readonly secret = inject(ActivatedRoute).snapshot.fragment ?? '';

  protected readonly refusal = signal<ResetRefusal | undefined>(undefined);
  protected readonly isSet = signal(false);
  /** The person the link is for, once looked up. */
  protected readonly name = signal<string | undefined>(undefined);
  /** Whether looking the link up found it no longer works. */
  protected readonly isNoLongerWorking = signal(false);

  async ngOnInit(): Promise<void> {
    if (!this.secret) {
      return;
    }
    const found = await this.passwordReset.lookUp(this.secret);
    if (found && 'name' in found) {
      this.name.set(found.name);
    } else if (found) {
      this.refusal.set(found);
      this.isNoLongerWorking.set(true);
    }
  }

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
          this.isNoLongerWorking.set(!!refusal?.isSpent);
          if (refusal?.isSpent) {
            afterNextRender(() => this.signIn()?.nativeElement.focus(), {
              injector: this.injector,
            });
          }
        },
      },
    },
  );
}
