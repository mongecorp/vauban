import { ChangeDetectionStrategy, Component, inject, output, signal } from '@angular/core';
import { form, FormField, FormRoot, required } from '@angular/forms/signals';
import { components } from '@contract';
import { Toasts } from '@core/toasts/toasts';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { InstallServiceAccounts } from '../install-service-accounts';
import { Sending } from '@shared/sending';

type Problem = components['schemas']['Problem'];

/** Creates a service account by its name; a refused name stays as typed, with why. */
@Component({
  selector: 'vb-create-service-account',
  imports: [FormRoot, FormField, HlmButtonImports, HlmFieldImports, HlmInputImports, Sending],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form [formRoot]="createForm" class="flex flex-col gap-4">
      <hlm-field>
        <label hlmFieldLabel for="service-account-name" i18n>Name (required)</label>
        <input
          hlmInput
          type="text"
          id="service-account-name"
          autocomplete="off"
          [aria-describedby]="
            refusal()
              ? 'service-account-name-rule service-account-name-refusal'
              : 'service-account-name-rule'
          "
          [aria-invalid]="refusal() ? 'true' : null"
          [formField]="createForm.name"
        />
        <p hlmFieldDescription id="service-account-name-rule" i18n>
          Lowercase letters, digits and <code class="font-mono">.</code>&ngsp;<code
            class="font-mono"
            >_</code
          >&ngsp;<code class="font-mono">-</code>, starting with a letter or a digit.
        </p>
        @if (createForm.name().touched()) {
          @for (error of createForm.name().errors(); track error) {
            <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
          }
        }
        @if (refusal(); as refusal) {
          <p id="service-account-name-refusal" role="alert" class="text-destructive text-sm">
            {{ refusal.detail }}
          </p>
        }
      </hlm-field>
      <div>
        <button hlmBtn type="submit" [vbSending]="createForm().submitting()">
          @if (createForm().submitting()) {
            <ng-container i18n>Creating…</ng-container>
          } @else {
            <ng-container i18n>Create service account</ng-container>
          }
        </button>
      </div>
    </form>
  `,
})
export class CreateForm {
  private readonly install = inject(InstallServiceAccounts);
  private readonly toasts = inject(Toasts);
  private readonly typed = signal({ name: '' });

  public readonly created = output();

  protected readonly refusal = signal<Problem | undefined>(undefined);

  public readonly createForm = form(
    this.typed,
    (schemaPath) => {
      required(schemaPath.name, { message: $localize`A name is required.` });
    },
    {
      submission: {
        action: async (field) => {
          const { name } = field().value();
          const created = await this.install.create(name);
          this.refusal.set(created && 'problem' in created ? created.problem : undefined);
          if (created && 'answer' in created) {
            field().reset({ name: '' });
            this.created.emit();
            this.toasts.done(
              $localize`:@@service-account.created:The service account ${name}:name: is created.`,
            );
          }
        },
      },
    },
  );
}
