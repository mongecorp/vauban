import { Clipboard } from '@angular/cdk/clipboard';
import { DatePipe, formatNumber, NgTemplateOutlet } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  effect,
  ElementRef,
  inject,
  input,
  signal,
  viewChild,
  LOCALE_ID,
} from '@angular/core';
import { RouterLink } from '@angular/router';
import { components } from '@contract';
import { Toasts } from '@core/toasts/toasts';
import { authorSaid } from '@shared/author-said';
import { algorithmSaid } from '@shared/key-algorithm';
import { GrantForm } from '@shared/grant-form';
import { Drawing } from '@shared/drawing';
import { Refusal } from '@shared/refusal';
import { severitySaid } from '@shared/severity';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { DenialPage } from './denial-page';
import { shortfallSaid } from './provenance-shortfall';
import { Page } from '@shared/page';

type DenialView = components['schemas']['DenialView'];
type GrantWaiver = components['schemas']['GrantWaiver'];

/** Denial: one refusal, permanent at its reference, and what can be done about it. */
@Component({
  selector: 'vb-denial',
  imports: [
    Page,
    DatePipe,
    Drawing,
    GrantForm,
    HlmButtonImports,
    NgTemplateOutlet,
    Refusal,
    RouterLink,
  ],
  providers: [DenialPage],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex flex-1' },
  template: `
    <section vbPage reading class="min-w-0 flex-1 gap-6">
      <header class="flex flex-col gap-1">
        <h1 class="page-title" i18n>Refused by policy</h1>
        <p class="text-muted-foreground font-mono text-sm break-all">{{ reference() }}</p>
      </header>
      @if (page.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
        <p class="text-sm" i18n>
          Look the artefact up in
          <a class="underline" routerLink="/supply/artefacts">Artefacts</a> to see its verdict now.
        </p>
      }
      @if (page.denial(); as denial) {
        <div role="status" aria-label="Whether this refusal stands" i18n-aria-label>
          @switch (denial.standing?.state) {
            @case ('superseded') {
              @if (denial.standing?.state === 'superseded' && denial.standing.current; as current) {
                <p class="font-medium" i18n>
                  Superseded: against
                  <a class="underline" [routerLink]="['/supply/advisories', current.advisorySet]"
                    >advisory set {{ current.advisorySet }}</a
                  >
                  the artefact is now
                  {{ current.verdict }}.
                </p>
              }
            }
            @case ('unknown') {
              <p class="font-medium" i18n>No verdict is held for this artefact now.</p>
            }
            @case ('stands') {
              <p class="font-medium">
                <span i18n>This refusal still stands.</span>
                @if (
                  denial.standing?.state === 'stands' &&
                  denial.standing.current.advisorySet !== denial.advisorySet
                ) {
                  <span i18n>
                    It now stands against
                    <a
                      class="underline"
                      [routerLink]="['/supply/advisories', denial.standing.current.advisorySet]"
                      >advisory set {{ denial.standing.current.advisorySet }}</a
                    >.
                  </span>
                }
              </p>
            }
          }
        </div>
        @let isSuperseded = denial.standing?.state === 'superseded';
        @let hasRemedy = !denial.advisory || !!denial.fixedVersion;
        <section aria-labelledby="can-do" class="flex flex-col gap-2">
          <h2 id="can-do" class="section-title" i18n>What you can do</h2>
          <div
            class="ruled flex flex-col gap-2 text-sm *:first:mt-2 [&>p.font-semibold]:text-xl [&>p.font-semibold]:text-balance"
          >
            @let trusting = denial.trustDeclaredBy ?? denial.repository;
            @if (isSuperseded) {
              @if (page.nowInForce(); as inForce) {
                <p i18n>
                  This refusal no longer stands, but {{ inForce.repository }} still refuses it, now
                  by rule {{ inForce.rule }}.
                </p>
                <p>
                  <a class="underline" [routerLink]="['/supply/denials', inForce.reference]" i18n
                    >See the refusal now in force</a
                  >
                </p>
              } @else if (
                denial.standing?.state === 'superseded' &&
                denial.standing.current.verdict === 'compliant'
              ) {
                <p i18n>This refusal no longer stands: there is nothing to clear.</p>
              } @else {
                <p i18n>This refusal no longer stands.</p>
              }
            } @else {
              @switch (denial.kind) {
                @case ('signature') {
                  @switch (denial.signature) {
                    @case ('signed-by-untrusted') {
                      @if (denial.signedByIssuer; as issuer) {
                        <p class="font-semibold break-all" i18n>
                          It is signed only by <bdi>{{ denial.signedBy }}</bdi>, identity issued by
                          <bdi>{{ issuer }}</bdi>, a signer {{ trusting }} does not trust.
                        </p>
                      } @else {
                        <p class="font-semibold break-all" i18n>
                          It is signed only by <bdi>{{ denial.signedBy }}</bdi>, a signer
                          {{ trusting }} does not trust.
                        </p>
                      }
                      <p i18n>
                        That is not a known vulnerability. {{ trusting }}’s trust policy naming this
                        signer clears it.
                      </p>
                      <p i18n>
                        Signing reads the image first, so it cannot be signed again here: sign it
                        with an identity or a key {{ trusting }} trusts in a repository that does
                        not require a signature, then promote it to {{ denial.repository }}. Its
                        signatures go with it.
                      </p>
                    }
                    @case ('keys-not-verified') {
                      <p class="font-semibold" i18n>
                        It was refused when Vauban did not verify signatures made with a key.
                      </p>
                      <p i18n>That is not a known vulnerability. Vauban does now: pull it again.</p>
                    }
                    @case ('signed-with-untrusted-key') {
                      <p class="font-semibold" i18n>
                        It is signed only with a key {{ trusting }} does not trust.
                      </p>
                      <p i18n>
                        That is not a known vulnerability. {{ trusting }}’s trust policy naming this
                        key clears it.
                      </p>
                      <p i18n>
                        Signing reads the image first, so it cannot be signed again here: sign it
                        with an identity or a key {{ trusting }} trusts in a repository that does
                        not require a signature, then promote it to {{ denial.repository }}. Its
                        signatures go with it.
                      </p>
                    }
                    @case ('check-under-way') {
                      <p class="font-semibold" i18n>
                        {{ trusting }} has just declared a key, and checking this digest’s
                        signatures against it is still under way.
                      </p>
                      <p i18n>That is not a known vulnerability. Retry shortly.</p>
                    }
                    @case ('algorithm-not-accepted') {
                      @let algorithm = algorithmSaid(denial.signatureAlgorithm);
                      <p class="font-semibold" i18n>
                        It is signed with {{ algorithm }}, which {{ trusting }} does not accept.
                      </p>
                      <p i18n>
                        That is not a known vulnerability. Signing this digest again with an
                        algorithm
                        {{ trusting }} accepts clears it. So does {{ trusting }}’s trust policy
                        accepting {{ algorithm }}.
                      </p>
                    }
                    @case ('log-algorithm-not-accepted') {
                      @let algorithm = algorithmSaid(denial.signatureAlgorithm);
                      <p class="font-semibold" i18n>
                        The log that recorded its signature signs with {{ algorithm }}, which
                        {{ trusting }} does not accept.
                      </p>
                      <p i18n>
                        That is not a known vulnerability. Signing this digest with a key
                        {{ trusting }} trusts clears it, as does {{ trusting }}’s trust policy
                        accepting {{ algorithm }}.
                      </p>
                    }
                    @case ('algorithm-not-known') {
                      <p class="font-semibold" i18n>
                        Which algorithm its signature was made with is not read yet.
                      </p>
                      <p i18n>
                        That is not a known vulnerability. Vauban reads it within a day of its
                        upgrade; pull it again then. Signing this digest again with an algorithm
                        {{ trusting }} accepts clears it at once.
                      </p>
                    }
                    @case ('upstream-not-asked') {
                      <p class="font-semibold" i18n>
                        The registry it comes from could not be asked for its signatures.
                      </p>
                      <p i18n>
                        {{ trusting }} serves only what a signer it trusts has signed. That is not a
                        known vulnerability. A signature {{ trusting }} trusts, pulled through
                        {{ trusting }}, clears it.
                      </p>
                    }
                    @case ('unsigned') {
                      <p class="font-semibold" i18n>It is unsigned.</p>
                      <p i18n>
                        {{ trusting }} serves only what a signer it trusts has signed. That is not a
                        known vulnerability.
                      </p>
                      <p i18n>
                        Signing reads the image first, so it cannot be signed here: sign it with an
                        identity or a key {{ trusting }} trusts in a repository that does not
                        require a signature, then promote it to {{ denial.repository }}. Its
                        signatures go with it.
                      </p>
                    }
                    @default {
                      <p class="font-semibold" i18n>
                        Vauban found no signature {{ trusting }} trusts.
                      </p>
                      <p i18n>That is not a known vulnerability.</p>
                    }
                  }
                }
                @case ('provenance') {
                  @if (provenanceSaid(denial); as said) {
                    <p class="font-semibold break-all">{{ said.why }}</p>
                    <p class="break-all" i18n>
                      That is not a known vulnerability. {{ said.clears }}
                    </p>
                  } @else {
                    <p class="font-semibold" i18n>Refused by rule {{ denial.rule }}.</p>
                  }
                }
                @case ('composition') {
                  <p class="font-semibold" i18n>Its composition could not be read in full.</p>
                  <p i18n>
                    This rule refuses what Vauban cannot see into. That is not a known
                    vulnerability. Rebuilding on a base image whose package database Vauban can read
                    clears it.
                  </p>
                  @if (!denial.waivable && denial.repository) {
                    <p i18n>
                      Or whoever may set the policy of {{ denial.repository }} can change it.
                    </p>
                  }
                  @if (denial.artefact) {
                    <p>
                      <a
                        class="underline"
                        [routerLink]="['/supply/artefacts', denial.artefact]"
                        i18n
                        >What could not be read</a
                      >
                    </p>
                  }
                }
                @case ('licence') {
                  @switch (denial.licence?.shortfall) {
                    @case ('not-allowed') {
                      <p class="font-semibold break-all" i18n>
                        {{ denial.component }} is licensed under {{ denial.licence?.expression }},
                        which {{ denial.repository }}’s policy does not allow.
                      </p>
                      <p class="break-all" i18n>
                        That is not a known vulnerability. Replacing {{ denial.component }} with one
                        under a licence {{ denial.repository }} allows clears it, as does
                        {{ denial.repository }}’s policy allowing this licence.
                      </p>
                    }
                    @case ('undetermined') {
                      <p class="font-semibold break-all" i18n>
                        Vauban could not determine the licence of {{ denial.component }}, and
                        {{ denial.repository }}’s policy refuses what it cannot tell.
                      </p>
                      <p class="break-all" i18n>
                        That is not a known vulnerability. A version of {{ denial.component }} that
                        declares its licence clears it, as does {{ denial.repository }}’s policy
                        accepting an undetermined licence.
                      </p>
                    }
                    @default {
                      <p class="font-semibold break-all" i18n>
                        {{ denial.component }} was refused by {{ denial.repository }}’s policy on
                        licences.
                      </p>
                      <p class="break-all" i18n>
                        That is not a known vulnerability. If its licence is not allowed, replacing
                        {{ denial.component }} with one under a licence
                        {{ denial.repository }} allows clears it, as does {{ denial.repository }}’s
                        policy allowing that licence. If its licence could not be determined, a
                        version that declares it clears it, as does {{ denial.repository }}’s policy
                        accepting an undetermined licence.
                      </p>
                    }
                  }
                }
                @case ('components') {
                  <p class="font-semibold" i18n>Vauban does not know its components.</p>
                  <p i18n>
                    It reads none in an artefact of this type. That is not a known vulnerability. An
                    SBOM of it, pushed as its referrer and signed by a signer
                    {{ denial.repository }} trusts, clears it unless a licence rule applies there;
                    so does {{ denial.repository }}’s policy disabling this rule.
                  </p>
                }
                @case ('age') {
                  @if (denial.ageCountedFrom; as countedFrom) {
                    <p class="font-semibold" i18n>
                      It is older than {{ denial.repository }} allows: its age is counted from
                      {{ countedFrom | date: 'yyyy-MM-dd' : 'UTC' }}.
                    </p>
                  } @else {
                    <p class="font-semibold" i18n>
                      It is older than {{ denial.repository }} allows.
                    </p>
                  }
                  <p i18n>
                    That is not a known vulnerability. Moving to a newer build clears it, as does
                    {{ denial.repository }}’s policy allowing an older one.
                  </p>
                }
                @case ('advisory-data') {
                  <p class="font-semibold" i18n>
                    It was judged against advisory data older than {{ denial.repository }} allows:
                    advisory set {{ denial.advisorySet }}.
                  </p>
                  <p i18n>
                    That is not a known vulnerability. It clears once the advisory feeds sync and it
                    is judged again.
                  </p>
                }
                @case ('finding') {
                  @if (denial.fixedVersion) {
                    <p class="text-base font-semibold">
                      <span aria-hidden="true">→</span>
                      <ng-container i18n>
                        Upgrade {{ denial.component }} to {{ denial.fixedVersion }}</ng-container
                      >
                    </p>
                    @if (denial.isVersionCompared === false) {
                      <p i18n>That version fixes {{ denial.advisory }}.</p>
                    } @else {
                      <p i18n>
                        That version fixes {{ denial.advisory }}, and upgrading clears this refusal.
                      </p>
                    }
                  } @else {
                    <p class="font-semibold" i18n>
                      No fixed version of {{ denial.component }} is known yet.
                    </p>
                    <p i18n>Upgrading cannot clear this refusal for now. A waiver can.</p>
                  }
                }
                @default {
                  <p class="font-semibold" i18n>Refused by rule {{ denial.rule }}.</p>
                }
              }
              @if (
                (denial.kind === 'signature' || denial.kind === 'provenance') &&
                denial.links.trust &&
                trusting
              ) {
                <p>
                  <a
                    class="underline"
                    [routerLink]="'/supply/repositories/' + trusting"
                    [fragment]="'trusted-signers'"
                    i18n
                    >What {{ trusting }} trusts</a
                  >
                </p>
              }
            }
            @if (denial.path; as path) {
              <p class="flex flex-wrap items-center gap-2">
                <span i18n
                  ><span class="text-muted-foreground">Found at</span>&ngsp;
                  <code class="font-mono text-xs break-all">{{ path }}</code></span
                >
                <button hlmBtn variant="outline" size="sm" type="button" (click)="copyPath(path)">
                  @if (isDigest(path)) {
                    <ng-container i18n>Copy the digest</ng-container>
                  } @else {
                    <ng-container i18n>Copy the path</ng-container>
                  }
                </button>
                <span role="status" class="text-muted-foreground">
                  @if (hasCopiedPath()) {
                    @if (isDigest(path)) {
                      <ng-container i18n>Copied the digest.</ng-container>
                    } @else {
                      <ng-container i18n>Copied the path.</ng-container>
                    }
                  }
                </span>
              </p>
            }
          </div>
        </section>
        @if (!hasRemedy && (page.isWaived() || (denial.waivable && !isSuperseded))) {
          <ng-container *ngTemplateOutlet="waiverRoute" />
        }
        <section aria-labelledby="why" class="flex flex-col gap-2">
          <h2 id="why" class="section-title" i18n>Why</h2>
          <dl class="ruled facts text-sm">
            <dt class="text-muted-foreground" i18n>Rule</dt>
            <dd>
              <code class="font-mono">{{ denial.rule }}</code>
            </dd>
            @if (denial.advisory) {
              <dt class="text-muted-foreground" i18n>Finding</dt>
              <dd>
                {{ findingSaid(denial) }}
                @if (denial.isVersionCompared === false) {
                  <p class="wrap-anywhere" i18n>
                    The version of {{ denial.component }} could not be compared with
                    {{ denial.advisory }}, so it may be affected.
                  </p>
                }
              </dd>
            }
            @if (denial.component) {
              <dt class="text-muted-foreground" i18n>In</dt>
              <dd class="break-all">{{ denial.component }}</dd>
            }
            @if (denial.artefact) {
              <dt class="text-muted-foreground" i18n>Artefact</dt>
              <dd>
                <a
                  class="font-mono underline"
                  [title]="denial.artefact"
                  [routerLink]="['/supply/artefacts', denial.artefact]"
                  >{{ short(denial.artefact) }}</a
                >
              </dd>
            }
            @if (denial.repository) {
              <dt class="text-muted-foreground" i18n>Repository</dt>
              <dd class="break-all">{{ denial.repository }}</dd>
            }
            @if (denial.supplied?.isJudgedOn && denial.supplied; as supplied) {
              <dt class="text-muted-foreground" i18n>Composition</dt>
              <dd class="wrap-anywhere">
                @if (supplied.signedBy.fingerprint) {
                  <ng-container i18n
                    >Supplied as an SBOM, signed with a key,
                    {{ supplied.signedBy.fingerprint }}</ng-container
                  >
                } @else {
                  <ng-container i18n
                    >Supplied as an SBOM, signed by <bdi>{{ supplied.signedBy.identity }}</bdi>,
                    identity issued by <bdi>{{ supplied.signedBy.issuer }}</bdi></ng-container
                  >
                }
              </dd>
            }
            @if (denial.trustDeclaredBy && denial.trustDeclaredBy !== denial.repository) {
              <dt class="text-muted-foreground" i18n>Trust declared by</dt>
              <dd class="break-all">{{ denial.trustDeclaredBy }}</dd>
            }
            @if (denial.advisorySet !== null && denial.advisorySet !== undefined) {
              <dt class="text-muted-foreground" i18n>Judged against</dt>
              <dd>
                <a class="underline" [routerLink]="['/supply/advisories', denial.advisorySet]" i18n
                  >advisory set {{ denial.advisorySet }}</a
                >
              </dd>
            }
          </dl>
        </section>
        <section aria-labelledby="who" class="flex flex-col gap-2">
          <h2 id="who" class="section-title" i18n>Who set this rule</h2>
          <div class="ruled">
            <p class="mt-3 text-sm" i18n>
              {{ authorSaid(denial.ruleAuthorName) }}, last changed
              {{ denial.ruleModifiedAt | date: 'yyyy-MM-dd HH:mm' : 'UTC' }} UTC
            </p>
          </div>
        </section>
        @if (hasRemedy && (page.isWaived() || (denial.waivable && !isSuperseded))) {
          <ng-container *ngTemplateOutlet="waiverRoute" />
        }
        <ng-template #waiverRoute>
          <details class="flex flex-col gap-3 text-sm" [open]="!hasRemedy">
            <summary #waiverRouteSummary class="cursor-pointer font-medium">
              @if (denial.fixedVersion) {
                <ng-container i18n>If you cannot upgrade</ng-container>
              } @else {
                <ng-container i18n>Ask for a waiver</ng-container>
              }
            </summary>
            <div class="mt-3 flex flex-col gap-2">
              @if (page.isWaived() || denial.links.waive) {
                @if (denial.links.waive && !page.isWaived()) {
                  <vb-grant-form
                    [prefill]="denial.links.waive.prefill"
                    [latestExpiry]="denial.links.waive.latestExpiry"
                    [consequence]="page.consequence()"
                    [refusal]="page.waiverRefusal()"
                    [isReviewing]="page.isReviewing()"
                    [isGranting]="page.isGranting()"
                    (consider)="page.consider($event)"
                    (grant)="waive($event)"
                    (edited)="page.change()"
                  />
                }
                @if (page.isWaived()) {
                  <p i18n>Waiver granted.</p>
                }
              } @else {
                <p i18n>
                  A waiver can be granted by anyone who may waive in {{ denial.repository }}.
                </p>
                <div>
                  <button
                    hlmBtn
                    variant="outline"
                    size="sm"
                    type="button"
                    (click)="copySummary()"
                    i18n
                  >
                    Copy a summary to send
                  </button>
                </div>
                <p role="status" class="text-muted-foreground text-sm">
                  @if (hasCopiedSummary()) {
                    <ng-container i18n>Copied a summary to send.</ng-container>
                  }
                </p>
              }
            </div>
          </details>
        </ng-template>
      }
    </section>
    @if (page.gate(); as gate) {
      <vb-drawing
        [name]="gate"
        class="sticky bottom-0 mr-2 w-2/5 max-w-140 shrink-0 self-end max-[75rem]:hidden"
      />
    }
  `,
})
export class Denial {
  private readonly clipboard = inject(Clipboard);

  protected readonly page = inject(DenialPage);
  private readonly toasts = inject(Toasts);
  private readonly waiverRouteSummary = viewChild<ElementRef<HTMLElement>>('waiverRouteSummary');
  protected readonly hasCopiedSummary = signal(false);
  protected readonly hasCopiedPath = signal(false);
  private readonly locale = inject(LOCALE_ID);

  /** The advisory, with its severity and CVSS base score where it states them. */
  protected findingSaid(denial: DenialView): string {
    const advisory = denial.advisory ?? '';
    const severity = denial.severity;
    const scored =
      denial.score == null ? undefined : formatNumber(denial.score, this.locale, '1.1-1');
    if (denial.isScoreStated === false && severity) {
      return $localize`${advisory}:advisory: (${severitySaid(severity)}:severity:, no CVSS base score stated; counted as 10.0)`;
    }
    if (denial.isScoreStated === false) {
      return $localize`${advisory}:advisory: (no CVSS base score stated; counted as 10.0)`;
    }
    if (denial.isSeverityStated === false && scored) {
      return $localize`${advisory}:advisory: (no severity stated; counted as critical; CVSS base score ${scored}:score:)`;
    }
    if (denial.isSeverityStated === false) {
      return $localize`${advisory}:advisory: (no severity stated; counted as critical)`;
    }
    if (severity && scored) {
      return $localize`${advisory}:advisory: (${severitySaid(severity)}:severity:, CVSS base score ${scored}:score:)`;
    }
    if (severity) {
      return $localize`${advisory}:advisory: (${severitySaid(severity)}:severity:)`;
    }
    if (scored) {
      return $localize`${advisory}:advisory: (CVSS base score ${scored}:score:)`;
    }
    return advisory;
  }

  protected readonly algorithmSaid = algorithmSaid;
  protected readonly authorSaid = authorSaid;

  protected provenanceSaid(denial: DenialView) {
    const trusting = denial.trustDeclaredBy ?? denial.repository ?? '';
    return denial.provenance
      ? shortfallSaid(denial.provenance, trusting, denial.repository ?? '')
      : undefined;
  }

  /** The denial's reference, from the route. */
  readonly reference = input.required<string>();

  constructor() {
    effect(() => void this.page.load(this.reference()));
  }

  /** Grants the waiver, then moves focus off the form it leaves with to what it was opened by. */
  protected async waive(waiver: GrantWaiver) {
    await this.page.waive(waiver);
    if (this.page.isWaived()) {
      this.toasts.done($localize`:@@waiver.granted:Waiver granted.`, () =>
        this.waiverRouteSummary()?.nativeElement.focus(),
      );
    }
  }

  /** Whether where it was found is a digest, as a Maven file is found by its own. */
  protected isDigest(path: string): boolean {
    return /^sha256:[0-9a-f]{64}$/.test(path);
  }

  protected copyPath(path: string) {
    this.hasCopiedPath.set(this.clipboard.copy(path));
  }

  protected copySummary() {
    this.hasCopiedSummary.set(this.clipboard.copy(this.page.summary()));
  }

  protected short(digest: string): string {
    return digest.slice(0, 'sha256:'.length + 12);
  }
}
