import { ChangeDetectionStrategy, Component, effect, inject, input } from '@angular/core';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideCircleCheck, lucideCircleHelp, lucideCircleX, lucideClock } from '@ng-icons/lucide';
import { Refusal } from '@shared/refusal';
import { ArtefactPage } from './artefact-page';
import { ArtefactComposition } from './components/artefact-composition';
import { ArtefactFindings } from './components/artefact-findings';
import { ArtefactPromotion } from './components/artefact-promotion';
import { PromotionDialog } from './components/promotion-dialog';
import { ArtefactWaivers } from './components/artefact-waivers';
import { unevaluableBecause, verdictSaid } from './verdicts';
import { RouterLink } from '@angular/router';

type RepositoryVerdictView = components['schemas']['RepositoryVerdictView'];
type VerdictRefusalView = components['schemas']['VerdictRefusalView'];

/** Artefact: one digest, where it is held, and how it stands. */
@Component({
  selector: 'vb-artefact',
  imports: [
    ArtefactComposition,
    ArtefactFindings,
    ArtefactPromotion,
    ArtefactWaivers,
    NgIcon,
    PromotionDialog,
    Refusal,
    RouterLink,
  ],
  providers: [
    ArtefactPage,
    provideIcons({ lucideCircleCheck, lucideCircleHelp, lucideCircleX, lucideClock }),
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Artefact</h1>
        <p class="text-muted-foreground font-mono text-sm break-all">{{ digest() }}</p>
      </header>
      @if (page.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (page.artefact(); as artefact) {
        <p class="text-muted-foreground text-sm">{{ artefact.mediaType }}</p>
        <section aria-labelledby="held-in" class="flex flex-col gap-2">
          <h2 id="held-in" class="text-lg font-semibold" i18n>Held in</h2>
          <ul aria-label="Held in" i18n-aria-label class="flex flex-col divide-y rounded-md border">
            @for (placement of artefact.placements; track placement.repository) {
              <li class="flex flex-wrap items-center gap-2 p-3 text-sm">
                <span class="font-medium">{{ placement.repository }}</span>
                @for (tag of placement.tags; track tag) {
                  <span class="rounded border px-1.5 font-mono text-xs">{{ tag }}</span>
                }
                @if (placement.isReleased) {
                  <span class="rounded border px-1.5 text-xs" i18n>Released</span>
                }
                <span class="text-muted-foreground ml-auto font-mono text-xs">
                  {{ moment(placement.pushedAt) }}
                </span>
              </li>
            }
          </ul>
        </section>
        @if (page.verdicts(); as verdicts) {
          <section aria-labelledby="verdicts" class="flex flex-col gap-2">
            <h2 id="verdicts" class="text-lg font-semibold" i18n>Verdicts</h2>
            <ul
              aria-label="Verdicts"
              i18n-aria-label
              class="flex flex-col divide-y rounded-md border"
            >
              @for (verdict of verdicts; track verdict.repository) {
                <li class="flex flex-col gap-1 p-3 text-sm">
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="font-medium">{{ verdict.repository }}</span>
                    <ng-icon [name]="said(verdict).icon" aria-hidden="true" />
                    <span>{{ explained(verdict) }}</span>
                  </div>
                  @if (verdict.refusal; as refusal) {
                    <p>{{ refusedBy(refusal) }}</p>
                  }
                  <p class="text-muted-foreground text-xs" i18n>
                    As of
                    <a
                      class="underline"
                      [routerLink]="['/supply/advisories', verdict.asOf.advisorySet]"
                      >advisory set {{ verdict.asOf.advisorySet }}</a
                    >, policy version {{ verdict.asOf.policyVersion }}, waiver set
                    {{ verdict.asOf.waiverSet }}.
                  </p>
                </li>
              }
            </ul>
          </section>
        }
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
  protected readonly page = inject(ArtefactPage);

  public readonly digest = input.required<string>();

  constructor() {
    effect(() => void this.page.load(this.digest()));
  }

  protected said(verdict: RepositoryVerdictView) {
    return verdictSaid(verdict.verdict);
  }

  /** The verdict in words, with why when it could not be judged. */
  protected explained(verdict: RepositoryVerdictView): string {
    const said = this.said(verdict).said;
    return verdict.unevaluable
      ? $localize`${said}:verdict:: ${unevaluableBecause(verdict.unevaluable)}:reason:.`
      : said;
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

  protected moment(pushedAt: string): string {
    return $localize`${pushedAt.slice(0, 16).replace('T', ' ')}:moment: UTC`;
  }
}
