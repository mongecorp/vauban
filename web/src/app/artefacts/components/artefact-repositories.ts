import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { components } from '@contract';
import { algorithmSaid } from '@shared/key-algorithm';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideLayers } from '@ng-icons/lucide';
import {
  signAttached,
  signAttention,
  signCheck,
  signCross,
  signDash,
  signPending,
  signQuestion,
} from '@shared/signs';
import { unevaluableBecause, verdictChip, verdictSaid } from '../verdicts';
import { isPartlyUncompared, uncomparedBesideVerdict } from '../comparison';

type ArtefactPlacementView = components['schemas']['ArtefactPlacementView'];
type RepositoryVerdictView = components['schemas']['RepositoryVerdictView'];
type VerdictRefusalView = components['schemas']['VerdictRefusalView'];
type VerdictSignatureView = components['schemas']['VerdictSignatureView'];

/** A repository holding the artefact, and the verdict a pull from it would meet once read. */
export interface Holding {
  readonly placement: ArtefactPlacementView;
  readonly verdict: RepositoryVerdictView | undefined;
  readonly isNothingToJudge: boolean;
}

/** Each repository holding it, its tags, when pushed, and its verdict with why, on one row each. */
@Component({
  selector: 'vb-artefact-repositories',
  imports: [NgIcon, RouterLink],
  providers: [
    provideIcons({
      lucideLayers,
      signAttached,
      signAttention,
      signCheck,
      signCross,
      signDash,
      signPending,
      signQuestion,
    }),
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let count = holdings().length;
    <section aria-labelledby="held-in" class="flex flex-col gap-2">
      <h2 id="held-in" class="section-title" i18n>
        {count, plural, =1 {In 1 repository} other {In {{ count }} repositories}}
      </h2>
      <ul class="flex flex-col ruled divide-y border-b">
        @for (holding of holdings(); track holding.placement.repository) {
          @let placement = holding.placement;
          <li class="flex flex-col gap-1 py-3 text-sm">
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-medium">{{ placement.repository }}</span>
              @for (tag of placement.tags; track tag) {
                <span class="bg-secondary rounded px-1.5 font-mono text-xs">{{ tag }}</span>
              }
              @if (placement.isReleased) {
                <span class="rounded border px-1.5 text-xs" i18n>Released</span>
              }
              @if (holding.verdict; as verdict) {
                <span
                  class="ml-1 flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-semibold"
                  [class]="chip(verdict)"
                >
                  <ng-icon [name]="said(verdict).icon" aria-hidden="true" />
                  {{ said(verdict).said }}
                </span>
              } @else if (holding.isNothingToJudge) {
                <span class="ml-3 flex items-center gap-1">
                  <ng-icon [name]="nothingToJudge.icon" aria-hidden="true" />
                  {{ nothingToJudge.said }}
                </span>
              }
              <span class="text-muted-foreground ml-auto font-mono text-xs" i18n>
                pushed {{ moment(placement.pushedAt) }}
              </span>
            </div>
            @if (holding.verdict; as verdict) {
              <div class="flex flex-col gap-1 pl-5">
                @if (verdict.refusal; as refusal) {
                  <p>{{ refusedBy(refusal) }}</p>
                }
                @if (verdict.signature; as signature) {
                  @if (signature.standing === 'trusted' && signature.index; as index) {
                    <p class="break-all" i18n>
                      {{ holding.placement.repository }} trusts the signer
                      <bdi>{{ signature.identity }}</bdi>, identity issued by
                      <bdi>{{ signature.issuer }}</bdi>, that signed the index
                      <a
                        class="font-mono text-xs underline underline-offset-4"
                        [routerLink]="['/supply/artefacts', index]"
                        [title]="index"
                        >{{ short(index) }}</a
                      >
                      listing it.
                    </p>
                  } @else if (signature.standing === 'trusted-key' && signature.index; as index) {
                    <p class="break-all" i18n>
                      {{ holding.placement.repository }} trusts the key
                      {{ signature.keyFingerprint }} that signed the index
                      <a
                        class="font-mono text-xs underline underline-offset-4"
                        [routerLink]="['/supply/artefacts', index]"
                        [title]="index"
                        >{{ short(index) }}</a
                      >
                      listing it.
                    </p>
                  } @else if (signature.standing === 'trusted') {
                    <p class="break-all" i18n>
                      {{ holding.placement.repository }} trusts its signer,
                      <bdi>{{ signature.identity }}</bdi>, identity issued by
                      <bdi>{{ signature.issuer }}</bdi>.
                    </p>
                    @if (signature.isPromisedOnly) {
                      <p i18n>
                        The log only promised to include its signature; no proof of inclusion is
                        kept.
                      </p>
                    }
                  } @else if (trustedBy(holding.placement.repository, signature); as said) {
                    <p class="break-all">{{ said }}</p>
                  }
                }
                @if (verdict.unevaluable; as reason) {
                  <p>{{ whyUnjudged(verdict.verdict, reason) }}</p>
                }
                @if (verdict.verdict === 'judged-by-image') {
                  <p i18n>Each image it lists is judged on its own.</p>
                }
                @if (verdict.attachedTo; as image) {
                  <p i18n>
                    It holds only signatures or attestations about the image
                    <a
                      class="font-mono text-xs underline underline-offset-4"
                      [routerLink]="['/supply/artefacts', image]"
                      [title]="image"
                      >{{ short(image) }}</a>, and is served with it.
                  </p>
                } @else {
                  <p class="text-muted-foreground text-xs" i18n>
                    As of
                    <a
                      class="underline"
                      [routerLink]="['/supply/advisories', verdict.asOf.advisorySet]"
                      [attr.aria-label]="
                        judgedAgainst(verdict.asOf.advisorySet, holding.placement.repository)
                      "
                      >advisory set {{ verdict.asOf.advisorySet }}</a
                    >, policy version {{ verdict.asOf.policyVersion }}, waiver set
                    {{ verdict.asOf.waiverSet }}.
                  </p>
                  @if (isPartlyUncompared(verdict.comparison)) {
                    <p class="text-muted-foreground text-xs">
                      {{ uncomparedBesideVerdict(verdict.comparison) }}
                    </p>
                  }
                  @if (verdict.supplied; as supplied) {
                    @if (!supplied.isJudgedOn) {
                      <p class="text-xs" i18n>
                        {{ holding.placement.repository }} did not judge it on the supplied SBOM:
                        its licence rules need a composition Vauban read itself.
                      </p>
                    } @else if (supplied.signedBy.fingerprint) {
                      <p class="text-xs" i18n>
                        Judged on the supplied SBOM, signed with a key
                        {{ holding.placement.repository }} trusts.
                      </p>
                    } @else {
                      <p class="text-xs" i18n>
                        Judged on the supplied SBOM, whose signer
                        {{ holding.placement.repository }} trusts.
                      </p>
                    }
                    @if (supplied.isJudgedOn && supplied.uncompared) {
                      <p class="text-muted-foreground text-xs" i18n>
                        {{ supplied.uncompared }} of the {{ supplied.components }} components it
                        names {supplied.uncompared, plural, =1 {was} other {were}} compared with no
                        advisory.
                      </p>
                    }
                  }
                }
              </div>
            }
          </li>
        }
      </ul>
    </section>
  `,
})
export class ArtefactRepositories {
  protected readonly isPartlyUncompared = isPartlyUncompared;
  protected readonly uncomparedBesideVerdict = uncomparedBesideVerdict;

  public readonly holdings = input.required<readonly Holding[]>();

  protected readonly nothingToJudge = verdictSaid('nothing-to-judge');

  protected short(digest: string): string {
    return digest.slice(0, 'sha256:'.length + 12);
  }

  protected judgedAgainst(advisorySet: number, repository: string): string {
    return $localize`advisory set ${advisorySet}:advisorySet:, which the verdict in ${repository}:repository: was judged against`;
  }

  protected chip(verdict: RepositoryVerdictView): string {
    return verdictChip(verdict.verdict);
  }

  protected said(verdict: RepositoryVerdictView) {
    return verdictSaid(verdict.verdict);
  }

  protected whyUnjudged(verdict: string, reason: string): string {
    const because = unevaluableBecause(reason);
    if (verdict === 'pending') {
      return $localize`Pending: ${because}:reason:.`;
    }
    if (verdict === 'given-up') {
      return $localize`Could not be evaluated: ${because}:reason:. An operator has to act before it can be pulled where policy is enforced.`;
    }
    return $localize`Not evaluated because ${because}:reason:. This is not a policy refusal.`;
  }

  /** The rule that refused, and the finding behind it, as one sentence. */
  protected refusedBy(refusal: VerdictRefusalView): string {
    const rule = refusal.rule;
    const advisory = refusal.advisory;
    const component = refusal.component;
    if (advisory && component) {
      return $localize`Refused by rule ${rule}:rule:, for ${advisory}:advisory: in ${component}:component:.`;
    }
    if (advisory) {
      return $localize`Refused by rule ${rule}:rule:, for ${advisory}:advisory:.`;
    }
    if (component) {
      return $localize`Refused by rule ${rule}:rule: in ${component}:component:.`;
    }
    return $localize`Refused by rule ${rule}:rule:.`;
  }

  /** Whether `repository` trusts what signed the artefact, as its verdict judged it. */
  protected trustedBy(repository: string, signature: VerdictSignatureView): string {
    switch (signature.standing) {
      case 'trusted-key':
        return $localize`${repository}:repository: trusts the key that signed it, ${signature.keyFingerprint}:fingerprint:.`;
      case 'signed-by-untrusted':
        return $localize`${repository}:repository: trusts none of its signers.`;
      case 'signed-with-untrusted-key':
        return $localize`${repository}:repository: trusts none of the keys that signed it.`;
      case 'check-under-way':
        return $localize`${repository}:repository: is still checking its signatures against a key it has just declared.`;
      case 'algorithm-not-accepted':
        return $localize`${repository}:repository: does not accept ${algorithmSaid(signature.algorithm)}:algorithm:, the algorithm it is signed with.`;
      case 'log-algorithm-not-accepted':
        return $localize`${repository}:repository: does not accept ${algorithmSaid(signature.algorithm)}:algorithm:, the algorithm of the log that recorded its signature.`;
      case 'algorithm-not-known':
        return $localize`Which algorithm it is signed with is not read yet.`;
      case 'keys-not-verified':
        return $localize`${repository}:repository: trusted public keys alone, which Vauban did not yet check signatures against.`;
      case 'upstream-not-asked':
        return $localize`The registry it comes from could not be asked for its signatures.`;
      default:
        return '';
    }
  }

  protected moment(pushedAt: string): string {
    return $localize`${pushedAt.slice(0, 16).replace('T', ' ')}:moment: UTC`;
  }
}
