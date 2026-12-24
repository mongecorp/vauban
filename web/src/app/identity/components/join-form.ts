import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  inject,
  Injector,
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
import { InvitationAcceptance, JoinRefusal } from '../invitation-acceptance';

/** Joining by an invitation's link: the secret in its fragment, and a password to choose. */
@Component({
  selector: 'vb-join-form',
  imports: [
    FormRoot,
    FormField,
    HlmButtonImports,
    HlmFieldImports,
    HlmInputImports,
    HlmInputGroupImports,
    PasswordReveal,
    RouterLink,
    Sending,
  ],
  providers: [InvitationAcceptance],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-col gap-6">
      <div class="flex flex-col items-center gap-1 text-center">
        @if (secret && !refusal()?.isSpent) {
          <h1 class="text-2xl font-bold" i18n>Join Vauban</h1>
          <p class="text-muted-foreground text-sm text-balance" i18n>
            Choose the password you will sign in with.
          </p>
        } @else {
          <h1 class="text-2xl font-bold" i18n>Invitation</h1>
        }
      </div>
      @if (!secret) {
        <p role="alert" class="text-sm" i18n>This link holds no invitation.</p>
        <a hlmBtn routerLink="/login" i18n>Sign in</a>
      } @else if (refusal()?.isSpent) {
        <p role="alert" class="text-sm">{{ refusal()?.detail }}</p>
        <a #signIn hlmBtn routerLink="/login" i18n>Sign in</a>
      } @else {
        <form [formRoot]="joinForm">
          <hlm-field-group>
            <hlm-field>
              <label hlmFieldLabel for="join-password" i18n>Choose a password (required)</label>
              <hlm-input-group>
                <input
                  hlmInputGroupInput
                  [type]="reveal.type()"
                  id="join-password"
                  autocomplete="new-password"
                  [formField]="joinForm.password"
                />
                <hlm-input-group-addon [align]="'inline-end'">
                  <vb-password-reveal #reveal [controls]="'join-password'" />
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
            <button hlmBtn type="submit" [vbSending]="joinForm().submitting()">
              @if (joinForm().submitting()) {
                <ng-container i18n="@@join.joining">Joining…</ng-container>
              } @else {
                <ng-container i18n>Join</ng-container>
              }
            </button>
          </hlm-field-group>
        </form>
      }
    </div>
  `,
})
export class JoinForm {
  private readonly acceptance = inject(InvitationAcceptance);
  private readonly injector = inject(Injector);
  /** Where focus goes once the form gives way to it. */
  private readonly signIn = viewChild<ElementRef<HTMLAnchorElement>>('signIn');

  /** The invitation's secret: only ever in the link's fragment, never sent to a page server. */
  protected readonly secret = inject(ActivatedRoute).snapshot.fragment ?? '';

  protected readonly refusal = signal<JoinRefusal | undefined>(undefined);

  public readonly joinForm = form(
    signal({ password: '' }),
    (schemaPath) => {
      required(schemaPath.password, { message: $localize`A password is required.` });
    },
    {
      submission: {
        action: async (field) => {
          const refusal = await this.acceptance.join(this.secret, field().value().password);
          this.refusal.set(refusal);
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
