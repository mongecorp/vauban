import { Clipboard } from '@angular/cdk/clipboard';
import { ChangeDetectionStrategy, Component, effect, inject, input, signal } from '@angular/core';
import { components } from '@contract';
import { Toasts } from '@core/toasts/toasts';
import { Refusal } from '@shared/refusal';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmTabsImports } from '@spartan-ng/helm/tabs';
import { FrameState } from '../shell/frame-state';
import { TrailName } from '../shell/trail-name';
import { ArtefactPage } from './artefact-page';
import { ArtefactComposition } from './components/artefact-composition';
import { SuppliedComposition } from './components/supplied-composition';
import { ArtefactFindings } from './components/artefact-findings';
import { ArtefactImages } from './components/artefact-images';
import { ImageFindings } from './components/image-findings';
import { ArtefactProvenance } from './components/artefact-provenance';
import { ArtefactSignatures } from './components/artefact-signatures';
import { ArtefactPromotion } from './components/artefact-promotion';
import { ArtefactQuality } from './components/artefact-quality';
import { ArtefactCrossing } from './components/artefact-crossing';
import { ArtefactRepositories } from './components/artefact-repositories';
import { ArtefactWaivers } from './components/artefact-waivers';
import { PromotionDialog } from './components/promotion-dialog';
import { mediaTypeSaid } from '@shared/named';
import { Page } from '@shared/page';
import { InFlight } from '@shared/sending';

type PromotionTargetView = components['schemas']['PromotionTargetView'];

/** Artefact: one digest, where it is held, and how it stands. */
@Component({
  selector: 'vb-artefact',
  imports: [
    Page,
    ArtefactComposition,
    SuppliedComposition,
    ArtefactFindings,
    ArtefactImages,
    ImageFindings,
    ArtefactPromotion,
    ArtefactProvenance,
    ArtefactSignatures,
    ArtefactQuality,
    ArtefactCrossing,
    ArtefactRepositories,
    ArtefactWaivers,
    HlmButtonImports,
    HlmTabsImports,
    PromotionDialog,
    Refusal,
  ],
  providers: [ArtefactPage],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage class="gap-6">
      <header class="flex flex-col gap-2">
        <h1 class="page-title">
          @if (page.title(); as title) {
            {{ title }}
          } @else {
            <ng-container i18n>Artefact</ng-container>
          }
        </h1>
        <p role="status" class="sr-only">{{ page.title() }}</p>
        <div class="flex flex-wrap items-center gap-3">
          <p class="text-muted-foreground font-mono text-sm break-all">{{ digest() }}</p>
          <button hlmBtn variant="outline" size="sm" type="button" (click)="copyDigest()" i18n>
            Copy the digest
          </button>
          <p role="status" class="text-muted-foreground text-sm">
            @if (hasCopiedDigest()) {
              <ng-container i18n>Copied the digest.</ng-container>
            }
          </p>
        </div>
        @if (page.artefact(); as artefact) {
          <p class="text-muted-foreground text-sm">{{ mediaTypeSaid(artefact.mediaType) }}</p>
        }
      </header>
      @if (page.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (page.artefact(); as artefact) {
        @if (page.isNothingToJudge()) {
          <p class="text-sm" i18n>
            It holds only a pom, so there is nothing to judge: no composition, no findings and no
            verdict.
          </p>
        }
        @if (page.composition(); as composition) {
          <vb-artefact-quality
            [composition]="composition"
            [isSupplied]="page.suppliedCompositions().length > 0"
          />
        }
        <div class="grid items-start gap-8 xl:grid-cols-2">
          <vb-artefact-repositories
            [holdings]="page.holdings()"
            [class.xl:col-span-2]="!page.crossing()"
          />
          @if (page.crossing(); as crossing) {
            <vb-artefact-crossing [crossing]="crossing" class="max-sm:hidden" />
          }
        </div>
        @if (page.images(); as listed) {
          <vb-artefact-images [images]="listed.images" [count]="listed.count" />
        }
        @if (!page.isNothingToJudge()) {
          <hlm-tabs [tab]="page.isMultiArch() ? 'findings' : 'composition'">
            <hlm-tabs-list
              variant="line"
              aria-label="Facets of this artefact"
              i18n-aria-label
              class="h-auto w-full flex-wrap justify-start border-b group-data-horizontal/tabs:h-auto"
            >
              @if (page.hasComposition()) {
                <button [hlmTabsTrigger]="'composition'" i18n>Composition</button>
              }
              @if (page.signatures() || page.provenance()) {
                <button [hlmTabsTrigger]="'provenance'" i18n>Provenance</button>
              }
              <button [hlmTabsTrigger]="'findings'">
                <ng-container i18n>Findings</ng-container>
                {{ page.findingsCount() }}
              </button>
              @if (page.hasWaivers()) {
                <button [hlmTabsTrigger]="'waivers'" i18n>Waivers</button>
              }
            </hlm-tabs-list>
            @if (page.hasComposition()) {
              <div [hlmTabsContent]="'composition'" class="flex flex-col gap-4">
                @for (supplied of page.suppliedCompositions(); track supplied.sbom) {
                  <vb-supplied-composition
                    [supplied]="supplied"
                    [isNeverRead]="page.composition()?.quality === 'not-read'"
                  />
                }
                @if (page.composition(); as composition) {
                  <vb-artefact-composition
                    [composition]="composition"
                    [shown]="page.shownComponents()"
                    (showAll)="page.isShowingAllComponents.set(true)"
                  />
                }
              </div>
            }
            @if (page.signatures() || page.provenance()) {
              <div [hlmTabsContent]="'provenance'" class="flex flex-col gap-6">
                @if (page.signatures(); as signatures) {
                  <section aria-labelledby="signatures" class="flex flex-col gap-2">
                    <h2 id="signatures" class="font-semibold" i18n>Signatures</h2>
                    <vb-artefact-signatures [signatures]="signatures" />
                  </section>
                }
                @if (page.provenance(); as provenance) {
                  <section aria-labelledby="provenance" class="flex flex-col gap-2">
                    <h2 id="provenance" class="font-semibold" i18n>Provenance</h2>
                    <vb-artefact-provenance [provenance]="provenance" />
                  </section>
                }
              </div>
            }
            <div [hlmTabsContent]="'findings'">
              @if (page.imageFindings(); as images) {
                <vb-image-findings [images]="images" [asOf]="frame?.view()?.advisorySet" />
              } @else if (page.findings(); as findings) {
                <vb-artefact-findings
                  [findings]="findings"
                  [comparison]="page.comparison()"
                  [asOf]="frame?.view()?.advisorySet"
                />
              }
            </div>
            @if (page.hasWaivers()) {
              <div [hlmTabsContent]="'waivers'">
                @if (page.waivers(); as waivers) {
                  <vb-artefact-waivers [repositories]="waivers" />
                }
              </div>
            }
          </hlm-tabs>
        }
        @if (page.isPromotable()) {
          <section aria-labelledby="promotion" class="flex flex-col gap-2">
            <h2 id="promotion" class="section-title" i18n>Promotion</h2>
            @for (placement of artefact.placements; track placement.repository) {
              @if (page.targets()[placement.repository]; as reached) {
                <vb-artefact-promotion
                  [from]="placement.repository"
                  [targets]="reached.targets"
                  [explanation]="reached.explanation"
                  [previews]="page.previews()[placement.repository] ?? {}"
                  [inFlight]="inFlight"
                  (preview)="preview(placement.repository, $event)"
                  (promote)="page.askToPromote(placement.repository, $event)"
                />
              }
            }
          </section>
        }
        @if (page.promoting(); as asked) {
          <vb-promotion-dialog
            [from]="asked.from"
            [target]="asked.target.repository"
            [isAsking]="true"
            [refusal]="page.promotionRefusal()"
            [isPromoting]="inFlight.has('promote ' + digest())"
            (confirmed)="promote($event)"
            (cancelled)="page.dismissPromotion()"
          />
        }
      }
    </section>
  `,
})
export class Artefact {
  private readonly clipboard = inject(Clipboard);
  private readonly trailName = inject(TrailName);
  private readonly toasts = inject(Toasts);

  protected readonly page = inject(ArtefactPage);
  protected readonly inFlight = new InFlight();
  protected readonly frame = inject(FrameState, { optional: true });
  protected readonly mediaTypeSaid = mediaTypeSaid;
  protected readonly hasCopiedDigest = signal(false);

  public readonly digest = input.required<string>();

  constructor() {
    effect(() => void this.page.load(this.digest()));
    effect(() => this.trailName.name.set(this.page.title()));
  }

  protected copyDigest() {
    this.hasCopiedDigest.set(this.clipboard.copy(this.digest()));
  }

  protected async preview(from: string, target: PromotionTargetView): Promise<void> {
    const problem = await this.inFlight.once(target.links.preview.href, () =>
      this.page.preview(from, target),
    );
    if (problem) {
      this.toasts.refuse(
        $localize`:@@promotion.not-previewed:Could not preview the promotion into ${target.repository}:repository:.`,
        problem,
      );
    }
  }

  protected async promote(tag: string): Promise<void> {
    const repository = await this.inFlight.once(`promote ${this.digest()}`, () =>
      this.page.promote(tag),
    );
    if (repository) {
      this.toasts.done(
        $localize`:@@promotion.made:Promoted into ${repository}:repository: as ${tag}:tag:.`,
      );
    }
  }
}
