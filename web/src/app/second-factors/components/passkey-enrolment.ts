import { ChangeDetectionStrategy, Component, inject, input, signal } from '@angular/core';
import { form, FormField, FormRoot, required } from '@angular/forms/signals';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { OwnFactors } from '../own-factors.service';
import { Refusal } from '@shared/refusal';
import { Sending } from '@shared/sending';
import { passkeyCreationSaid } from '../words';

type Affordance = components['schemas']['Affordance'];
type Problem = components['schemas']['Problem'];

/** Adds a passkey as offered: its name, then the passkey the browser creates. */
@Component({
  selector: 'vb-passkey-enrolment',
  imports: [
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
    @if (isNaming()) {
      <form [formRoot]="passkeyForm" class="flex flex-col gap-3 rounded-md border p-4 text-sm">
        <hlm-field>
          <label hlmFieldLabel for="passkey-name" i18n>Name of the passkey (required)</label>
          <input hlmInput type="text" id="passkey-name" [formField]="passkeyForm.name" />
          @if (passkeyForm.name().touched()) {
            @for (error of passkeyForm.name().errors(); track error) {
              <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
            }
          }
        </hlm-field>
        <div class="flex gap-2">
          <button hlmBtn size="sm" type="submit" [vbSending]="passkeyForm().submitting()">
            {{ creationSaid(passkeyForm().submitting()) }}
          </button>
          <button hlmBtn variant="ghost" size="sm" type="button" (click)="isNaming.set(false)" i18n>
            Cancel
          </button>
        </div>
      </form>
    } @else {
      <button hlmBtn variant="outline" size="sm" type="button" (click)="isNaming.set(true)" i18n>
        Add a passkey
      </button>
    }
    @if (refusal(); as refusal) {
      <vb-refusal class="mt-2 block" [problem]="refusal" />
    }
  `,
})
export class PasskeyEnrolment {
  private readonly own = inject(OwnFactors);

  public readonly offered = input.required<Affordance>();

  protected readonly isNaming = signal(false);
  protected readonly creationSaid = passkeyCreationSaid;
  protected readonly refusal = signal<Problem | undefined>(undefined);

  public readonly passkeyForm = form(
    signal({ name: '' }),
    (schemaPath) => required(schemaPath.name, { message: $localize`A name is required.` }),
    {
      submission: {
        action: async (field) => {
          const refusal = await this.own.enrolPasskey(this.offered(), field().value().name);
          this.refusal.set(refusal);
          if (refusal === undefined) {
            this.isNaming.set(false);
          }
        },
      },
    },
  );
}
