import { Clipboard } from '@angular/cdk/clipboard';
import { ChangeDetectionStrategy, Component, inject, input, signal } from '@angular/core';
import { form, FormField, FormRoot, pattern, required } from '@angular/forms/signals';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { Enrolment } from '../enrolment.service';
import { Step } from '../second-step.service';

type Affordance = components['schemas']['Affordance'];
type EnrolledSessionView = components['schemas']['EnrolledSessionView'];
type TotpEnrolmentView = components['schemas']['TotpEnrolmentView'];

@Component({
  selector: 'vb-enrolment-form',
  imports: [FormRoot, FormField, HlmFieldImports, HlmInputImports, HlmButtonImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (enrolled(); as enrolled) {
      <hlm-field-group>
        <div class="flex flex-col items-center gap-1 text-center">
          <h1 class="text-2xl font-bold">Save your recovery codes</h1>
          <p class="text-muted-foreground text-sm text-balance">
            Each code signs you in once if you lose your second factor. Keep them somewhere safe:
            they are shown only now.
          </p>
        </div>
        <ol class="grid grid-cols-2 gap-2 font-mono text-sm">
          @for (code of enrolled.recoveryCodes; track code) {
            <li>{{ code }}</li>
          }
        </ol>
        <hlm-field>
          <button hlmBtn variant="outline" type="button" (click)="copy(enrolled.recoveryCodes)">
            Copy the {{ enrolled.recoveryCodes.length }} recovery codes
          </button>
          <p role="status" class="text-muted-foreground text-sm">
            @if (hasCopied()) {
              Copied the {{ enrolled.recoveryCodes.length }} recovery codes.
            }
          </p>
        </hlm-field>
        <hlm-field>
          <button hlmBtn type="button" (click)="continue(enrolled)">Continue</button>
        </hlm-field>
      </hlm-field-group>
    } @else if (enrolment.due(); as due) {
      <hlm-field-group>
        <div class="flex flex-col items-center gap-1 text-center">
          <h1 class="text-2xl font-bold">Set up a second factor</h1>
          <p class="text-muted-foreground text-sm text-balance">{{ due.detail }}</p>
        </div>
        @if (awaiting(); as awaiting) {
          <div class="flex flex-col gap-2 text-sm">
            <p>Add this setup key to your authenticator app, then type the code it shows.</p>
            <p>
              Setup key:
              <code class="font-mono break-all">{{ awaiting.secret }}</code>
            </p>
            <p>
              Or the address the app reads:
              <code class="font-mono break-all">{{ awaiting.uri }}</code>
            </p>
          </div>
          <form [formRoot]="codeForm">
            <hlm-field>
              <label hlmFieldLabel for="enrolment-code">
                Code from your authenticator app (required)
              </label>
              <input
                hlmInput
                type="text"
                id="enrolment-code"
                inputmode="numeric"
                autocomplete="one-time-code"
                [formField]="codeForm.code"
                [aria-describedby]="codeRefusal() ? 'enrolment-code-refusal' : null"
              />
              @if (codeForm.code().touched()) {
                @for (error of codeForm.code().errors(); track error) {
                  <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
                }
              }
              @if (codeRefusal(); as refusal) {
                <p id="enrolment-code-refusal" role="alert" class="text-destructive text-sm">
                  {{ refusal }}
                </p>
              }
            </hlm-field>
            <hlm-field class="mt-4">
              <button hlmBtn type="submit" [disabled]="codeForm().submitting()">
                {{ codeForm().submitting() ? 'Confirming…' : 'Confirm' }}
              </button>
            </hlm-field>
          </form>
        } @else {
          <hlm-field>
            <button
              hlmBtn
              type="button"
              [disabled]="isWaiting()"
              (click)="beginTotp(due.affordances.enrolTotp)"
            >
              Use an authenticator app
            </button>
          </hlm-field>
          <hlm-field>
            <button
              hlmBtn
              variant="outline"
              type="button"
              [disabled]="isWaiting()"
              (click)="enrolPasskey(due.affordances.enrolPasskey)"
            >
              {{ isWaiting() ? 'Waiting for the server or your passkey…' : 'Use a passkey' }}
            </button>
          </hlm-field>
          @if (refusal(); as refusal) {
            <p role="alert" class="text-destructive text-sm">{{ refusal }}</p>
          }
        }
        <hlm-field>
          <button hlmBtn variant="ghost" type="button" (click)="enrolment.signOut()">
            Sign out
          </button>
        </hlm-field>
      </hlm-field-group>
    }
  `,
})
export class EnrolmentForm {
  protected readonly enrolment = inject(Enrolment);
  private readonly clipboard = inject(Clipboard);

  /** The URL the person was on before signing in was asked of them. */
  public readonly returnTo = input<string>();

  protected readonly awaiting = signal<TotpEnrolmentView | undefined>(undefined);
  protected readonly enrolled = signal<EnrolledSessionView | undefined>(undefined);
  protected readonly refusal = signal<string | undefined>(undefined);
  protected readonly codeRefusal = signal<string | undefined>(undefined);
  protected readonly isWaiting = signal(false);
  protected readonly hasCopied = signal(false);

  public readonly codeForm = form(
    signal({ code: '' }),
    (schemaPath) => {
      required(schemaPath.code, { message: 'A code is required.' });
      pattern(schemaPath.code, /^\d{6}$/, { message: 'The code is six digits.' });
    },
    {
      submission: {
        action: async (field) => {
          const awaiting = this.awaiting();
          if (awaiting) {
            const step = await this.enrolment.confirmTotp(awaiting.confirm, field().value().code);
            this.codeRefusal.set(this.enrolledBy(step));
          }
        },
      },
    },
  );

  protected async beginTotp(offered: Affordance) {
    this.isWaiting.set(true);
    const step = await this.enrolment.beginTotp(offered);
    this.isWaiting.set(false);
    if ('refusal' in step) {
      this.refusal.set(step.refusal);
      return;
    }
    this.awaiting.set(step.answer);
  }

  protected async enrolPasskey(offered: Affordance) {
    this.isWaiting.set(true);
    this.refusal.set(this.enrolledBy(await this.enrolment.enrolPasskey(offered)));
    this.isWaiting.set(false);
  }

  protected copy(codes: string[]) {
    this.hasCopied.set(this.clipboard.copy(codes.join('\n')));
  }

  protected continue(enrolled: EnrolledSessionView) {
    this.enrolled.set(undefined);
    return this.enrolment.continue(enrolled, this.returnTo());
  }

  private enrolledBy(step: Step<EnrolledSessionView>): string | undefined {
    if ('refusal' in step) {
      return step.refusal;
    }
    this.enrolled.set(step.answer);
    return undefined;
  }
}
