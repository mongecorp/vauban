import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  Injector,
  input,
  signal,
  viewChild,
} from '@angular/core';
import { form, FormField, FormRoot, pattern, required } from '@angular/forms/signals';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { OwnFactors } from '../own-factors.service';
import { FirstCodeField } from '@shared/first-code-field';
import { Refusal } from '@shared/refusal';
import { Sending } from '@shared/sending';
import { confirmSaid } from '../words';

type Affordance = components['schemas']['Affordance'];
type Problem = components['schemas']['Problem'];
type TotpEnrolmentView = components['schemas']['TotpEnrolmentView'];

const WRONG_CODE = 'urn:vauban:problem:totp-code-wrong';

/** Adds an authenticator app as offered: its setup key, then its name and first code. */
@Component({
  selector: 'vb-totp-enrolment',
  imports: [
    FirstCodeField,
    FormRoot,
    FormField,
    HlmButtonImports,
    HlmFieldImports,
    HlmInputImports,
    Refusal,
    Sending,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (awaiting(); as awaiting) {
      <div class="flex flex-col gap-3 rounded-lg border p-4 text-sm">
        <p i18n>
          Add this setup key to your authenticator app, then name it and type the code it shows.
        </p>
        <p i18n>
          Setup key:
          <code class="font-mono break-all">{{ awaiting.secret }}</code>
        </p>
        <p i18n>
          Or the address the app reads:
          <code class="font-mono break-all">{{ awaiting.uri }}</code>
        </p>
        <form [formRoot]="totpForm" class="flex flex-col gap-3">
          <hlm-field>
            <label hlmFieldLabel for="totp-name" i18n
              >Name of the authenticator app (required)</label
            >
            <input #name hlmInput type="text" id="totp-name" [formField]="totpForm.name" />
            @if (totpForm.name().touched()) {
              @for (error of totpForm.name().errors(); track error) {
                <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
              }
            }
          </hlm-field>
          <vb-first-code-field
            [fieldId]="'totp-code'"
            [code]="totpForm.code"
            [refusal]="codeRefusal()"
          />
          <div class="flex gap-2">
            <button hlmBtn size="sm" type="submit" [vbSending]="totpForm().submitting()">
              {{ confirmSaid(totpForm().submitting()) }}
            </button>
            <button hlmBtn variant="ghost" size="sm" type="button" (click)="cancel()" i18n>
              Cancel
            </button>
          </div>
        </form>
      </div>
    } @else {
      <button
        #addApp
        hlmBtn
        variant="outline"
        size="sm"
        type="button"
        [vbSending]="isWaiting()"
        (click)="begin()"
        i18n
      >
        Add an authenticator app
      </button>
    }
    @if (otherRefusal(); as refusal) {
      <vb-refusal class="mt-2 block" [problem]="refusal" />
    }
    <p role="status" class="text-sm">{{ addedSaid() }}</p>
  `,
})
export class TotpEnrolment {
  private readonly own = inject(OwnFactors);
  private readonly injector = inject(Injector);
  private readonly name = viewChild<ElementRef<HTMLInputElement>>('name');
  private readonly addApp = viewChild<ElementRef<HTMLButtonElement>>('addApp');

  public readonly offered = input.required<Affordance>();

  protected readonly awaiting = signal<TotpEnrolmentView | undefined>(undefined);
  private readonly refusal = signal<Problem | undefined>(undefined);
  protected readonly isWaiting = signal(false);
  /** That an authenticator app was added, said once the focus has landed; nothing before. */
  protected readonly addedSaid = signal('');
  protected readonly codeRefusal = computed(() => {
    const refusal = this.refusal();
    return refusal?.type === WRONG_CODE ? refusal.detail : undefined;
  });
  protected readonly otherRefusal = computed(() =>
    this.codeRefusal() ? undefined : this.refusal(),
  );
  protected readonly confirmSaid = confirmSaid;

  public readonly totpForm = form(
    signal({ name: '', code: '' }),
    (schemaPath) => {
      required(schemaPath.name, { message: $localize`A name is required.` });
      required(schemaPath.code, { message: $localize`A code is required.` });
      pattern(schemaPath.code, /^\d{6}$/, { message: $localize`The code is six digits.` });
    },
    {
      submission: {
        action: async (field) => {
          const awaiting = this.awaiting();
          if (!awaiting) {
            return;
          }
          const { name, code } = field().value();
          const enrolment = await this.own.confirmTotp(awaiting, code, name);
          this.refusal.set('problem' in enrolment ? enrolment.problem : undefined);
          if ('isWithRecoveryCodes' in enrolment) {
            this.awaiting.set(undefined);
            this.added(name, enrolment.isWithRecoveryCodes);
          }
        },
      },
    },
  );

  protected cancel() {
    this.awaiting.set(undefined);
    afterNextRender(() => this.addApp()?.nativeElement.focus(), { injector: this.injector });
  }

  protected async begin() {
    if (this.isWaiting()) {
      return;
    }
    this.addedSaid.set('');
    this.isWaiting.set(true);
    const begun = await this.own.beginTotp(this.offered());
    this.isWaiting.set(false);
    this.refusal.set('problem' in begun ? begun.problem : undefined);
    if ('answer' in begun) {
      this.awaiting.set(begun.answer);
      afterNextRender(() => this.name()?.nativeElement.focus(), { injector: this.injector });
    }
  }

  /** Puts focus back on adding another, unless recovery codes came with it, then says it. */
  private added(name: string, isWithRecoveryCodes: boolean) {
    afterNextRender(
      () => {
        if (!isWithRecoveryCodes) {
          this.addApp()?.nativeElement.focus();
        }
        this.addedSaid.set($localize`:@@totp.added:Authenticator app “${name}:name:” added.`);
      },
      { injector: this.injector },
    );
  }
}
