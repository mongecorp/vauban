import { ChangeDetectionStrategy, Component, inject, input, LOCALE_ID } from '@angular/core';
import { components } from '@contract';
import { algorithmSaid } from '@shared/key-algorithm';

type RepositoryTrustView = components['schemas']['RepositoryTrustView'];

/** The signers a repository trusts, and the public keys it keeps, as its trust policy names them. */
@Component({
  selector: 'vb-trusted-signers',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex flex-col gap-3' },
  template: `
    @if (trust().signers.length > 0) {
      <ul class="ruled item-list divide-y border-b">
        @for (signer of trust().signers; track $index) {
          <li class="break-all">
            @if (signer.workflow) {
              <span class="font-medium">{{ signer.workflow }}</span>&ngsp;
              <span class="text-muted-foreground" i18n
                >workflow on any version tag, identity issued by {{ signer.issuer }}</span
              >
            } @else {
              <span class="font-medium">{{ signer.identity }}</span>&ngsp;
              <span class="text-muted-foreground" i18n>identity issued by {{ signer.issuer }}</span>
            }
          </li>
        }
      </ul>
    } @else if (trust().keys.length === 0) {
      <p i18n>
        It trusts no signer, so a rule requiring a signature refuses everything pulled from it.
      </p>
    }
    @if (trust().keys.length > 0) {
      <p i18n>
        {trust().keys.length, plural,
          =1 {1 public key trusted.}
          other {{{ trust().keys.length }} public keys trusted.}
        }
      </p>
      @for (key of trust().keys; track $index) {
        @if (key.isReadable) {
          <details>
            <summary class="cursor-pointer break-all" i18n>
              {{ algorithmSaid(key.algorithm) }} key
              <code class="font-mono text-xs">{{ key.fingerprint }}</code>
            </summary>
            <pre class="overflow-x-auto font-mono text-xs">{{ key.key }}</pre>
          </details>
        } @else {
          <p i18n>A key Vauban cannot read, declared before keys were checked.</p>
        }
      }
    }
    @if (trust().algorithms; as algorithms) {
      <p i18n>It accepts only signatures made with {{ allSaid(algorithms) }}.</p>
    }
  `,
})
export class TrustedSigners {
  public readonly trust = input.required<RepositoryTrustView>();
  protected readonly algorithmSaid = algorithmSaid;
  private readonly locale = inject(LOCALE_ID);

  protected allSaid(algorithms: string[]): string {
    return new Intl.ListFormat(this.locale, { type: 'conjunction' }).format(
      algorithms.map((algorithm) => algorithmSaid(algorithm)),
    );
  }
}
