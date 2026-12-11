import { Clipboard } from '@angular/cdk/clipboard';
import { ChangeDetectionStrategy, Component, effect, inject, input, signal } from '@angular/core';
import { Refusal } from '@shared/refusal';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { TrailName } from '../shell/trail-name';
import { ArtefactPage } from './artefact-page';
import { ArtefactComposition } from './components/artefact-composition';
import { ArtefactFindings } from './components/artefact-findings';
import { ArtefactPromotion } from './components/artefact-promotion';
import { ArtefactQuality } from './components/artefact-quality';
import { ArtefactRepositories } from './components/artefact-repositories';
import { ArtefactWaivers } from './components/artefact-waivers';
import { PromotionDialog } from './components/promotion-dialog';

/** Artefact: one digest, where it is held, and how it stands. */
@Component({
  selector: 'vb-artefact',
  imports: [
    ArtefactComposition,
    ArtefactFindings,
    ArtefactPromotion,
    ArtefactQuality,
    ArtefactRepositories,
    ArtefactWaivers,
    HlmButtonImports,
    PromotionDialog,
    Refusal,
  ],
  providers: [ArtefactPage],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex flex-col gap-6 p-6">
      <header class="flex flex-col gap-2">
        <h1 class="text-2xl font-semibold">
          @if (page.title(); as title) {
            {{ title }}
          } @else {
            <ng-container i18n>Artefact</ng-container>
          }
        </h1>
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
          <p class="text-muted-foreground text-sm">{{ artefact.mediaType }}</p>
        }
      </header>
      @if (page.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (page.artefact(); as artefact) {
        @if (page.composition(); as composition) {
          <vb-artefact-quality [composition]="composition" />
        }
        <vb-artefact-repositories [holdings]="page.holdings()" />
        @if (page.composition(); as composition) {
          <section aria-labelledby="composition" class="flex flex-col gap-2">
            <h2 id="composition" class="text-lg font-semibold" i18n>Composition</h2>
            <vb-artefact-composition [composition]="composition" />
          </section>
        }
        @if (page.findings(); as findings) {
          <section aria-labelledby="findings" class="flex flex-col gap-2">
            <h2 id="findings" class="text-lg font-semibold" i18n>Findings</h2>
            <vb-artefact-findings [findings]="findings" />
          </section>
        }
        @if (page.waivers(); as waivers) {
          <section aria-labelledby="waivers" class="flex flex-col gap-2">
            <h2 id="waivers" class="text-lg font-semibold" i18n>Waivers</h2>
            <vb-artefact-waivers [repositories]="waivers" />
          </section>
        }
        <section aria-labelledby="promotion" class="flex flex-col gap-2">
          <h2 id="promotion" class="text-lg font-semibold" i18n>Promotion</h2>
          @for (placement of artefact.placements; track placement.repository) {
            @if (page.targets()[placement.repository]; as targets) {
              <vb-artefact-promotion
                [from]="placement.repository"
                [targets]="targets"
                [previews]="page.previews()[placement.repository] ?? {}"
                [promoted]="page.promoted()[placement.repository] ?? {}"
                (preview)="page.preview(placement.repository, $event)"
                (promote)="page.askToPromote(placement.repository, $event)"
              />
            }
          }
        </section>
        @if (page.promoting(); as asked) {
          <vb-promotion-dialog
            [from]="asked.from"
            [target]="asked.target.repository"
            [isAsking]="true"
            [refusal]="page.promotionRefusal()"
            (confirmed)="page.promote($event)"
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

  protected readonly page = inject(ArtefactPage);
  protected readonly hasCopiedDigest = signal(false);

  public readonly digest = input.required<string>();

  constructor() {
    effect(() => void this.page.load(this.digest()));
    effect(() => this.trailName.name.set(this.page.title()));
  }

  protected copyDigest() {
    this.hasCopiedDigest.set(this.clipboard.copy(this.digest()));
  }
}
