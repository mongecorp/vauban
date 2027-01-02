import { DecimalPipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, effect, inject, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DegradedBanners } from '@shared/degraded-banners';
import { Refusal } from '@shared/refusal';
import { Sign } from '@shared/sign';
import { HlmSkeletonImports } from '@spartan-ng/helm/skeleton';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { AffectedAnswer, causeSaid } from './affected-answer';
import { AdvisoryQuestion } from './components/advisory-question';
import { HeldAs } from './components/held-as';
import { Page } from '@shared/page';
import { InFlight, Sending } from '@shared/sending';

/** Find affected: what an advisory affects across every held artefact the person reads. */
@Component({
  selector: 'vb-affected',
  imports: [
    Page,
    AdvisoryQuestion,
    DecimalPipe,
    DegradedBanners,
    HeldAs,
    HlmButtonImports,
    HlmSkeletonImports,
    Refusal,
    RouterLink,
    Sign,
    Sending,
  ],
  providers: [AffectedAnswer],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <vb-degraded-banners [degraded]="page.staleFeeds()" />
    <section vbPage class="gap-6">
      <header class="flex flex-col gap-1">
        <h1 class="page-title" i18n>What {{ id() }} affects</h1>
        <p class="text-muted-foreground text-sm" i18n>
          Every held artefact you read, released first. An artefact whose composition is not known
          complete is undetermined, never unaffected.
        </p>
      </header>
      <vb-advisory-question [asked]="id()" />
      @if (page.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      } @else if (!page.isOffered()) {
        <p class="text-muted-foreground" i18n>Find affected is not offered to you.</p>
      } @else if (!page.answer()) {
        <div class="flex flex-col gap-3" aria-hidden="true">
          <hlm-skeleton class="h-5 w-1/2" />
          <hlm-skeleton class="h-36 w-full" />
        </div>
      }
      @if (page.answer(); as answer) {
        @if (answer.advisories.length === 0) {
          <p i18n>No feed knows {{ id() }}.</p>
        } @else {
          <ul aria-label="Records" i18n-aria-label class="flex flex-wrap gap-x-4 gap-y-1 text-sm">
            @for (advisory of answer.advisories; track advisory.feed + advisory.id) {
              <li>
                <strong>{{ advisory.id }}</strong>
                <span class="text-muted-foreground"> {{ advisory.feed }}</span>
                @if (advisory.isWithdrawn) {
                  <span i18n> withdrawn by its feed</span>
                } @else if (advisory.isNoLongerListed) {
                  <span i18n> no longer listed by its feed</span>
                }
              </li>
            }
            @if (answer.moreAdvisories > 0) {
              <li class="text-muted-foreground" i18n="@@affected.moreAdvisories">
                {answer.moreAdvisories, plural,
                  =1 {and 1 more advisory, not found in an artefact you read}
                  other {
                    and {{ answer.moreAdvisories | number }} more advisories, none found in an
                    artefact you read
                  }
                }
              </li>
            }
          </ul>
          <section aria-label="What it affects" i18n-aria-label class="grid gap-6 sm:grid-cols-3">
            <div class="border-foreground flex flex-col gap-1 border-t-3 pt-3">
              <p class="text-refused flex items-center gap-1.5 text-sm font-semibold">
                <vb-sign name="signCross" /> <ng-container i18n>Affected</ng-container>
              </p>
              <p class="page-title tabular-nums">{{ answer.affected.count }}</p>
              @if (answer.judgedOnSupplied; as judged) {
                <p class="text-muted-foreground text-sm" i18n>
                  {judged, plural,
                    =1 {
                      1 artefact judged on a supplied SBOM is not searched here; its page shows its
                      findings from that SBOM.
                    }
                    other {
                      {{ judged }} artefacts judged on a supplied SBOM are not searched here; each
                      one’s page shows its findings from that SBOM.
                    }
                  }
                </p>
              }
            </div>
            <div class="border-foreground flex flex-col gap-1 border-t-3 pt-3">
              <p class="text-undetermined flex items-center gap-1.5 text-sm font-semibold">
                <vb-sign name="signQuestion" />
                <ng-container i18n>Undetermined — cannot tell</ng-container>
              </p>
              <p class="page-title tabular-nums">{{ answer.undetermined.count }}</p>
              @if (answer.undetermined.causes.length > 0) {
                <ul aria-label="Why" i18n-aria-label class="flex flex-col gap-0.5 text-sm">
                  @for (counted of answer.undetermined.causes; track counted.cause) {
                    <li class="flex gap-2">
                      <span class="w-[3ch] text-right tabular-nums">{{ counted.count }}</span>
                      <span>{{ cause(counted.cause) }}</span>
                    </li>
                  }
                </ul>
              }
            </div>
            <div class="border-foreground flex flex-col gap-1 border-t-3 pt-3">
              <p class="text-compliant flex items-center gap-1.5 text-sm font-semibold">
                <vb-sign name="signCheck" /> <ng-container i18n>Unaffected</ng-container>
              </p>
              <p class="page-title tabular-nums">{{ answer.unaffected.count }}</p>
              <p class="text-muted-foreground text-sm" i18n>
                Held, of complete composition, and not found affected.
              </p>
            </div>
          </section>
          @if (page.affected().length > 0) {
            <section aria-labelledby="affected" class="flex flex-col gap-2">
              <h2 id="affected" class="section-title" i18n>Affected</h2>
              <ul class="flex flex-col ruled item-list divide-y border-b">
                @for (artefact of page.affected(); track artefact.digest) {
                  <li class="flex flex-wrap items-center gap-2 text-sm">
                    <vb-held-as [placements]="artefact.placements" />
                    @if (artefact.isReleased) {
                      <span class="rounded border px-1.5 text-xs" i18n>Released</span>
                    }
                    <a
                      class="font-mono text-xs underline underline-offset-4"
                      [title]="artefact.digest"
                      [routerLink]="'/artefacts/' + artefact.digest"
                      >{{ short(artefact.digest) }}</a
                    >
                    <span class="text-muted-foreground">
                      @for (found of artefact.advisories; track found.feed + found.id) {
                        {{ found.id }}
                      }
                    </span>
                  </li>
                }
              </ul>
              @if (page.moreAffected(); as more) {
                <div>
                  <button
                    hlmBtn
                    variant="outline"
                    type="button"
                    [vbSending]="inFlight.has(more.href)"
                    (click)="inFlight.once(more.href, () => page.showMoreAffected())"
                    i18n
                  >
                    Show more affected
                  </button>
                </div>
              }
            </section>
          }
          @if (page.undetermined().length > 0) {
            <section aria-labelledby="undetermined" class="flex flex-col gap-2">
              <h2 id="undetermined" class="section-title" i18n>Undetermined</h2>
              <ul class="flex flex-col ruled item-list divide-y border-b">
                @for (artefact of page.undetermined(); track artefact.digest) {
                  <li class="flex flex-wrap items-center gap-2 text-sm">
                    <vb-held-as [placements]="artefact.placements" />
                    @if (artefact.isReleased) {
                      <span class="rounded border px-1.5 text-xs" i18n>Released</span>
                    }
                    <a
                      class="font-mono text-xs underline underline-offset-4"
                      [title]="artefact.digest"
                      [routerLink]="'/artefacts/' + artefact.digest"
                      >{{ short(artefact.digest) }}</a
                    >
                    <span class="text-muted-foreground">{{ cause(artefact.cause) }}</span>
                  </li>
                }
              </ul>
              @if (page.moreUndetermined(); as more) {
                <div>
                  <button
                    hlmBtn
                    variant="outline"
                    type="button"
                    [vbSending]="inFlight.has(more.href)"
                    (click)="inFlight.once(more.href, () => page.showMoreUndetermined())"
                    i18n
                  >
                    Show more undetermined
                  </button>
                </div>
              }
            </section>
          }
        }
      }
    </section>
  `,
})
export class Affected {
  protected readonly page = inject(AffectedAnswer);
  protected readonly inFlight = new InFlight();

  public readonly id = input.required<string>();

  constructor() {
    effect(() => void this.page.load(this.id()));
  }

  protected short(digest: string): string {
    return digest.slice(0, 'sha256:'.length + 12);
  }

  protected cause(cause: string): string {
    return causeSaid(cause);
  }
}
