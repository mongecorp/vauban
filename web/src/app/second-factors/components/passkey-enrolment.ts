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
import { Toasts } from '@core/toasts/toasts';
import { FitsTheWindow } from '@shared/dialog-fit';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';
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
    FitsTheWindow,
    HlmDialogImports,
    FormRoot,
    FormField,
    HlmButtonImports,
    HlmFieldImports,
    HlmInputImports,
    Refusal,
    Sending,
  ],
  host: { class: 'contents' },
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <button #addPasskey hlmBtn variant="outline" size="sm" type="button" (click)="begin()" i18n>
      Add a passkey
    </button>
    @if (isNaming()) {
      <hlm-dialog [state]="'open'" (closed)="cancel()">
        <ng-template hlmDialogPortal>
          <hlm-dialog-content [showCloseButton]="false" vbFitsTheWindow>
            <hlm-dialog-header>
              <h2 hlmDialogTitle i18n>Add a passkey</h2>
            </hlm-dialog-header>
            <form [formRoot]="passkeyForm" class="flex flex-col gap-3 text-sm">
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
                <button hlmBtn variant="ghost" size="sm" type="button" (click)="cancel()" i18n>
                  Cancel
                </button>
              </div>
            </form>
            @if (refusal(); as refusal) {
              <vb-refusal [problem]="refusal" />
            }
          </hlm-dialog-content>
        </ng-template>
      </hlm-dialog>
    } @else if (refusal(); as refusal) {
      <vb-refusal class="basis-full" [problem]="refusal" />
    }
  `,
})
export class PasskeyEnrolment {
  private readonly own = inject(OwnFactors);
  private readonly injector = inject(Injector);
  private readonly toasts = inject(Toasts);
  private readonly addPasskey = viewChild<ElementRef<HTMLButtonElement>>('addPasskey');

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
    this.isNaming.set(true);
  }

  protected cancel() {
    this.isNaming.set(false);
    afterNextRender(() => this.addPasskey()?.nativeElement.focus(), { injector: this.injector });
  }

  /** Puts focus back on adding another, unless recovery codes came with it, then says it. */
  private added(name: string, isWithRecoveryCodes: boolean) {
    this.toasts.done($localize`:@@passkey.added:Passkey “${name}:name:” added.`, () => {
      if (!isWithRecoveryCodes) {
        this.addPasskey()?.nativeElement.focus();
      }
    });
  }
}
