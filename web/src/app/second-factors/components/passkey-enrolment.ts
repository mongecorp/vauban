import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  inject,
  Injector,
  input,
  signal,
  viewChild,
} from '@angular/core';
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
          <input
            #passkeyName
            hlmInput
            type="text"
            id="passkey-name"
            [formField]="passkeyForm.name"
          />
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
          <button hlmBtn variant="ghost" size="sm" type="button" (click)="cancel()" i18n>
            Cancel
          </button>
        </div>
      </form>
    } @else {
      <button #addPasskey hlmBtn variant="outline" size="sm" type="button" (click)="begin()" i18n>
        Add a passkey
      </button>
    }
    @if (refusal(); as refusal) {
      <vb-refusal class="mt-2 block" [problem]="refusal" />
    }
    <p role="status" class="text-sm">{{ addedSaid() }}</p>
  `,
})
export class PasskeyEnrolment {
  private readonly own = inject(OwnFactors);
  private readonly injector = inject(Injector);
  private readonly passkeyName = viewChild<ElementRef<HTMLInputElement>>('passkeyName');
  private readonly addPasskey = viewChild<ElementRef<HTMLButtonElement>>('addPasskey');

  public readonly offered = input.required<Affordance>();

  protected readonly isNaming = signal(false);
  protected readonly creationSaid = passkeyCreationSaid;
  protected readonly refusal = signal<Problem | undefined>(undefined);
  /** That a passkey was added, said once the focus has landed; nothing before. */
  protected readonly addedSaid = signal('');

  public readonly passkeyForm = form(
    signal({ name: '' }),
    (schemaPath) => required(schemaPath.name, { message: $localize`A name is required.` }),
    {
      submission: {
        action: async (field) => {
          const name = field().value().name;
          const enrolment = await this.own.enrolPasskey(this.offered(), name);
          this.refusal.set('problem' in enrolment ? enrolment.problem : undefined);
          if ('isWithRecoveryCodes' in enrolment) {
            this.isNaming.set(false);
            this.added(name, enrolment.isWithRecoveryCodes);
          }
        },
      },
    },
  );

  protected begin() {
    this.addedSaid.set('');
    this.isNaming.set(true);
    afterNextRender(() => this.passkeyName()?.nativeElement.focus(), { injector: this.injector });
  }

  protected cancel() {
    this.isNaming.set(false);
    afterNextRender(() => this.addPasskey()?.nativeElement.focus(), { injector: this.injector });
  }

  /** Puts focus back on adding another, unless recovery codes came with it, then says it. */
  private added(name: string, isWithRecoveryCodes: boolean) {
    afterNextRender(
      () => {
        if (!isWithRecoveryCodes) {
          this.addPasskey()?.nativeElement.focus();
        }
        this.addedSaid.set($localize`:@@passkey.added:Passkey “${name}:name:” added.`);
      },
      { injector: this.injector },
    );
  }
}
