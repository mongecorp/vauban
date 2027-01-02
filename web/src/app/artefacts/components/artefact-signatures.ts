import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { components } from '@contract';
import { algorithmSaid } from '@shared/key-algorithm';

type ArtefactSignaturesView = components['schemas']['ArtefactSignaturesView'];

/** The signatures attached to an artefact: who or what key signed it, and whether each verifies. */
@Component({
  selector: 'vb-artefact-signatures',
  imports: [DatePipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @switch (signatures().reading) {
      @case ('not-read-yet') {
        <p class="text-sm" i18n>Signatures are not read yet. Nothing is claimed until they are.</p>
      }
      @case ('never-read-for-this-kind') {
        <p class="text-sm" i18n>Vauban does not read signatures for this kind of artefact.</p>
      }
      @default {
        @if (signatures().signatures.length === 0) {
          <p class="text-sm" i18n>No signature is attached to this digest.</p>
        } @else {
          <ul class="flex flex-col ruled item-list divide-y border-b">
            @for (signature of signatures().signatures; track signature.digest) {
              <li class="flex flex-col gap-1 text-sm">
                @if (signature.signedBy; as signer) {
                  <p class="break-all" i18n>
                    Signed by <bdi>{{ signer.identity }}</bdi>, identity issued by
                    <bdi>{{ signer.issuer }}</bdi>.
                  </p>
                  @if (signature.loggedAt; as loggedAt) {
                    @if (signature.proof === 'signed-promise') {
                      <p class="text-muted-foreground text-xs" i18n>
                        Logged {{ loggedAt | date: 'yyyy-MM-dd HH:mm' : 'UTC' }} UTC; the log only
                        promised to include it.
                      </p>
                    } @else {
                      <p class="text-muted-foreground text-xs" i18n>
                        Logged {{ loggedAt | date: 'yyyy-MM-dd HH:mm' : 'UTC' }} UTC, with a proof
                        of inclusion.
                      </p>
                    }
                  }
                } @else if (signature.signedWithKey; as key) {
                  <p class="break-all" i18n>
                    Signed with a key, {{ algorithmSaid(key.algorithm) }}
                    <code class="font-mono text-xs">{{ key.fingerprint }}</code>.
                  </p>
                } @else {
                  <p i18n>
                    <span class="font-medium">Not verified:</span>
                    {{ signature.notVerifiedBecause }}
                  </p>
                }
              </li>
            }
          </ul>
          <p class="text-muted-foreground text-xs" i18n>
            Verifying says who signed it, not that a repository trusts them: each repository says so
            with its verdict.
          </p>
        }
      }
    }
  `,
})
export class ArtefactSignatures {
  public readonly signatures = input.required<ArtefactSignaturesView>();
  protected readonly algorithmSaid = algorithmSaid;
}
