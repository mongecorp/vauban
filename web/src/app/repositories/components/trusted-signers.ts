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
  `,
})
export class TrustedSigners {
  public readonly trust = input.required<RepositoryTrustView>();
  protected readonly algorithmSaid = algorithmSaid;
}

const ALGORITHMS: Record<string, string> = {
  'ecdsa-p256': 'ECDSA P-256',
  'ecdsa-p384': 'ECDSA P-384',
  'ecdsa-p521': 'ECDSA P-521',
  ed25519: 'Ed25519',
  rsa: 'RSA',
};

/** A key's algorithm as its standard names it. */
function algorithmSaid(algorithm: string | null | undefined): string {
  return algorithm ? (ALGORITHMS[algorithm] ?? algorithm) : '';
}
