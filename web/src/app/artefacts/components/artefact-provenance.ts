import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { components } from '@contract';

type ArtefactProvenanceView = components['schemas']['ArtefactProvenanceView'];

/** The SLSA provenance attached to an artefact: who built it from what, and whether that verifies. */
@Component({
  selector: 'vb-artefact-provenance',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @switch (provenance().reading) {
      @case ('not-read-yet') {
        <p class="text-sm" i18n>Provenance is not read yet. Nothing is claimed until it is.</p>
      }
      @case ('never-read-for-this-kind') {
        <p class="text-sm" i18n>Vauban does not read provenance for this kind of artefact.</p>
      }
      @default {
        @if (provenance().attestations.length === 0) {
          <p class="text-sm" i18n>
            No provenance attestation is attached to this digest. One that a build tool only lists
            inside a multi-arch image is not signed, and is not read.
          </p>
        } @else {
          <ul class="flex flex-col ruled item-list divide-y border-b">
            @for (attestation of provenance().attestations; track attestation.digest) {
              <li class="flex flex-col gap-2 text-sm">
                <dl class="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1">
                  <dt class="text-muted-foreground" i18n>Built by</dt>
                  <dd class="break-all">
                    @if (attestation.builder.href; as href) {
                      <a class="underline" [href]="href"
                        ><bdi>{{ attestation.builder.name }}</bdi></a
                      >
                    } @else {
                      <bdi>{{ attestation.builder.name }}</bdi>
                    }
                  </dd>
                  <dt class="text-muted-foreground" i18n>From</dt>
                  <dd class="break-all">
                    @if (attestation.source.href; as href) {
                      <a class="underline" [href]="href"
                        ><bdi>{{ attestation.source.name }}</bdi></a
                      >
                    } @else {
                      <bdi>{{ attestation.source.name }}</bdi>
                    }
                  </dd>
                  <dt class="text-muted-foreground" i18n>Attestation</dt>
                  <dd class="font-mono text-xs" [title]="attestation.digest">
                    {{ short(attestation.digest) }}
                  </dd>
                </dl>
                @if (attestation.verifies && attestation.signedBy; as signer) {
                  <p class="break-all" i18n>
                    Its attestation verifies, signed by <bdi>{{ signer.identity }}</bdi>, identity
                    issued by <bdi>{{ signer.issuer }}</bdi>.
                  </p>
                } @else {
                  <p i18n>
                    <span class="font-medium">Not verified:</span>&ngsp;<bdi>{{
                      attestation.notVerifiedBecause
                    }}</bdi>
                    What it states is kept as stated until it verifies.
                  </p>
                }
              </li>
            }
          </ul>
          <p class="text-muted-foreground text-xs" i18n>
            Verifying says who signed it, not that a repository trusts them.
          </p>
        }
      }
    }
  `,
})
export class ArtefactProvenance {
  public readonly provenance = input.required<ArtefactProvenanceView>();

  protected short(digest: string): string {
    return digest.slice(0, 'sha256:'.length + 12);
  }
}
