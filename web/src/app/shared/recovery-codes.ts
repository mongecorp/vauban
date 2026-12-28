import { Clipboard } from '@angular/cdk/clipboard';
import { ChangeDetectionStrategy, Component, inject, input, signal } from '@angular/core';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { signCheck } from '@shared/signs';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';

/** Recovery codes shown once: numbered, read down then across, and copied all at once. */
@Component({
  selector: 'vb-recovery-codes',
  imports: [HlmButtonImports, HlmFieldImports, NgIcon],
  providers: [provideIcons({ signCheck })],
  host: { class: '@container block' },
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <ol
      class="ruled marker:text-muted-foreground grid list-inside list-decimal gap-x-6 font-mono text-sm @sm:grid-flow-col @sm:grid-rows-5"
    >
      @for (code of codes(); track code) {
        <li class="border-b py-1.75">{{ code }}</li>
      }
    </ol>
    <hlm-field class="mt-4">
      <button hlmBtn variant="outline" type="button" (click)="copy()" i18n>
        Copy the {{ codes().length }} recovery codes
      </button>
      <p role="status" class="text-compliant text-sm">
        @if (hasCopied()) {
          <ng-icon name="signCheck" class="mr-1.5 align-text-bottom" aria-hidden="true" />
          <ng-container i18n>Copied the {{ codes().length }} recovery codes.</ng-container>
        }
      </p>
    </hlm-field>
  `,
})
export class RecoveryCodes {
  private readonly clipboard = inject(Clipboard);

  public readonly codes = input.required<string[]>();

  protected readonly hasCopied = signal(false);

  protected copy() {
    this.hasCopied.set(this.clipboard.copy(this.codes().join('\n')));
  }
}
