import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { components } from '@contract';

type RepositoryTrustView = components['schemas']['RepositoryTrustView'];

/** The signers a repository trusts, and the public keys it keeps, as its trust policy names them. */
@Component({
  selector: 'vb-trusted-signers',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (trust().signers.length > 0) {
      <ul class="flex flex-col gap-1">
        @for (signer of trust().signers; track signer.identity + signer.issuer) {
          <li class="break-all">
            <span class="font-medium">{{ signer.identity }}</span>
            <span class="text-muted-foreground" i18n>identity issued by {{ signer.issuer }}</span>
          </li>
        }
      </ul>
    } @else {
      <p i18n>
        It trusts no signer, so a rule requiring a signature refuses everything pulled from it.
      </p>
    }
    @if (trust().keys.length > 0) {
      <p i18n>
        {trust().keys.length, plural,
          =1 {1 public key kept}
          other {{{ trust().keys.length }} public keys kept}

        }, not yet used to check a signature.
      </p>
      @for (key of trust().keys; track $index) {
        <details>
          <summary class="cursor-pointer" i18n>Public key {{ $index + 1 }}</summary>
          <pre class="overflow-x-auto font-mono text-xs">{{ key }}</pre>
        </details>
      }
    }
  `,
})
export class TrustedSigners {
  public readonly trust = input.required<RepositoryTrustView>();
}
