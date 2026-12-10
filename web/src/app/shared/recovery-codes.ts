import { Clipboard } from '@angular/cdk/clipboard';
import { ChangeDetectionStrategy, Component, inject, input, signal } from '@angular/core';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';

/** Recovery codes shown once: numbered, read down then across, and copied all at once. */
@Component({
  selector: 'vb-recovery-codes',
  imports: [HlmButtonImports, HlmFieldImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <ol class="grid list-inside list-decimal grid-flow-col grid-rows-5 gap-2 font-mono text-sm">
      @for (code of codes(); track code) {
        <li>{{ code }}</li>
      }
    </ol>
    <hlm-field class="mt-4">
      <button hlmBtn variant="outline" type="button" (click)="copy()" i18n>
        Copy the {{ codes().length }} recovery codes
      </button>
      <p role="status" class="text-muted-foreground text-sm">
        @if (hasCopied()) {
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
