import { ChangeDetectionStrategy, Component, inject, LOCALE_ID, OnInit } from '@angular/core';
import { NgTemplateOutlet } from '@angular/common';
import { RouterLink } from '@angular/router';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { signCheck, signDash } from '@shared/signs';
import { DegradedBanners } from '@shared/degraded-banners';
import { NoMatch } from '@shared/no-match';
import { Refusal } from '@shared/refusal';
import { noLongerSyncedSaid } from '@shared/feed';
import { scoreSaid } from '@shared/score';
import { SeverityScale } from '@shared/severity-scale';
import { TableImports } from '@shared/table';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmSkeletonImports } from '@spartan-ng/helm/skeleton';
import { AffectedArtefacts } from './components/affected-artefacts';
import { FindingFilters } from './components/finding-filters';
import { FindingsTotal } from './components/findings-total';
import { FindingsRegister } from './findings-register';
import { Page } from '@shared/page';
import { InFlight, Sending } from '@shared/sending';

/** Findings: each advisory found where something is held, the most released first. */
@Component({
  selector: 'vb-findings',
  imports: [
    NgTemplateOutlet,
    Page,
    AffectedArtefacts,
    DegradedBanners,
    FindingFilters,
    FindingsTotal,
    HlmButtonImports,
    HlmSkeletonImports,
    NgIcon,
    NoMatch,
    Refusal,
    RouterLink,
    SeverityScale,
    TableImports,
    Sending,
  ],
  providers: [FindingsRegister, provideIcons({ signCheck, signDash })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <vb-degraded-banners [degraded]="register.staleFeeds()" />
    <section vbPage class="gap-6">
      <header class="flex flex-col gap-1">
        <h1 id="findings" class="page-title" i18n>Findings</h1>
        <p class="text-muted-foreground text-sm" i18n>
          One row per advisory, the most released first.
        </p>
        @if (register.advisorySet(); as advisorySet) {
          <p class="text-muted-foreground text-sm">
            @if (register.refreshedAt(); as refreshedAt) {
              <ng-container i18n
                >As of
                <a class="underline" [routerLink]="['/advisories', advisorySet]"
                  >advisory set {{ advisorySet }}</a
                >
                · every feed as of {{ utc(refreshedAt) }} or later</ng-container
              >
            } @else {
              <ng-container i18n
                >As of
                <a class="underline" [routerLink]="['/advisories', advisorySet]"
                  >advisory set {{ advisorySet }}</a
                >
                · no feed keeps the advisories up to date</ng-container
              >
            }
          </p>
        }
      </header>
      @if (register.isOffered()) {
        <vb-finding-filters />
        <p class="text-sm" aria-live="polite">{{ register.statement() }}</p>
      }
      @if (!register.isOffered()) {
        <p class="text-muted-foreground" i18n>The findings are not offered to you.</p>
      } @else if (register.advisories(); as advisories) {
        @if (advisories.length === 0 && register.isNarrowed()) {
          <vb-no-match
            said="No advisory matches these filters."
            i18n-said
            [clearings]="register.clearings()"
            (clear)="register.clear($event)"
          />
        } @else if (advisories.length === 0) {
          <p i18n>
            No findings across the repositories you can read, as of
            <a class="underline" [routerLink]="['/advisories', register.advisorySet()]"
              >advisory set {{ register.advisorySet() }}</a
            >.
          </p>
        } @else {
          <p class="text-muted-foreground text-sm" i18n>
            Counted where held: an artefact in three repositories counts three times.
          </p>
          <div
            class="@container overflow-x-auto"
            role="region"
            aria-labelledby="findings"
            tabindex="0"
          >
            <table vbTable class="min-w-232">
              <thead vbTableHead>
                <tr>
                  <th vbHeaderCell scope="col" i18n>Advisory</th>
                  <th vbHeaderCell scope="col" class="w-36" i18n>Severity and score</th>
                  <th vbHeaderCell scope="col" class="w-20 text-right" i18n>Held</th>
                  <th vbHeaderCell scope="col" class="w-28 text-right" i18n>Released</th>
                  <th vbHeaderCell scope="col" class="w-40" i18n>Fix</th>
                  <th vbHeaderCell scope="col" class="w-52 text-right" i18n>Waived</th>
                </tr>
              </thead>
              <tbody vbTableBody>
                @for (row of advisories; track row.feed + row.advisory) {
                  <tr>
                    <th vbCell scope="row">
                      @if (row.links.affected) {
                        <button
                          type="button"
                          class="text-left underline-offset-4 hover:underline"
                          [attr.aria-expanded]="register.isExpanded(row)"
                          (click)="register.toggle(row)"
                        >
                          <ng-container
                            *ngTemplateOutlet="advisoryOf; context: { $implicit: row }"
                          />
                        </button>
                      } @else {
                        <ng-container *ngTemplateOutlet="advisoryOf; context: { $implicit: row }" />
                      }
                      @if (!row.isFeedSynced) {
                        <span class="text-muted-foreground block text-xs">{{
                          noLongerSyncedSaid(row.feed)
                        }}</span>
                      }
                    </th>
                    <td vbCell>
                      @if (row.severity) {
                        <vb-severity-scale [severity]="row.severity" />
                      } @else {
                        <span class="text-muted-foreground" i18n>No severity stated</span>
                      }
                      @if (scoreSaid(row.score, row.isScoreStated, locale); as score) {
                        &ngsp;<span class="text-muted-foreground mt-1 block text-xs">{{
                          score
                        }}</span>
                      }
                    </td>
                    <td vbCell class="text-right tabular-nums">{{ row.affectedHoldings }}</td>
                    <td vbCell class="text-right tabular-nums">{{ row.released }}</td>
                    <td vbCell>
                      @if (row.isFixAvailable) {
                        <span class="inline-flex items-center gap-1"
                          ><ng-icon name="signCheck" aria-hidden="true" /><span i18n
                            >Published</span
                          ></span
                        >
                      } @else {
                        <span class="inline-flex items-center gap-1"
                          ><ng-icon name="signDash" aria-hidden="true" /><span i18n
                            >None published</span
                          ></span
                        >
                      }
                    </td>
                    <td vbCell class="text-right tabular-nums" i18n>
                      {{ row.waived }} waived of {{ row.released }} released
                    </td>
                  </tr>
                  @if (row.links.affected && register.isExpanded(row)) {
                    <tr>
                      <td vbCell colspan="6">
                        <div class="sticky left-3 max-w-[calc(100cqw-1.5rem)]">
                          <vb-affected-artefacts [link]="row.links.affected" />
                        </div>
                      </td>
                    </tr>
                  }
                }
              </tbody>
            </table>
            <ng-template #advisoryOf let-row>
              <span class="font-medium">{{ row.advisory }}</span>
              <span class="text-muted-foreground block text-xs">
                {{ row.feed }}
                @if (row.firstFoundIn && row.firstFoundIn === register.advisorySet()) {
                  <span class="text-foreground ml-1 inline-block rounded border px-1.5" i18n
                    >New in advisory set {{ row.firstFoundIn }}</span
                  >
                } @else if (row.firstFoundIn) {
                  ·
                  <ng-container i18n
                    >First found in advisory set {{ row.firstFoundIn }}</ng-container
                  >
                } @else {
                  · <ng-container i18n>First found in an advisory set not recorded</ng-container>
                }
              </span>
            </ng-template>
          </div>
          <vb-findings-total [total]="register.total()" />
          @if (register.refusal(); as refusal) {
            <vb-refusal [problem]="refusal" />
          }
          @if (register.newerSet(); as newerSet) {
            <div role="status" class="flex flex-col items-start gap-2">
              <p i18n>
                Advisory set {{ newerSet }} was committed while this list was read, so the next rows
                would be counted against another set. The rows above stay as of advisory set
                {{ register.advisorySet() }}.
              </p>
              <button
                hlmBtn
                variant="outline"
                type="button"
                [vbSending]="inFlight.has('start')"
                (click)="inFlight.once('start', () => register.readFromTheStart())"
                i18n
              >
                Read from the start, as of advisory set {{ newerSet }}
              </button>
            </div>
          } @else if (register.more(); as more) {
            <div>
              <button
                hlmBtn
                variant="outline"
                type="button"
                [vbSending]="inFlight.has(more.href)"
                (click)="inFlight.once(more.href, () => register.showMore())"
                i18n
              >
                Show more
              </button>
            </div>
          }
        }
      } @else if (register.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      } @else {
        <div class="flex flex-col gap-2" aria-hidden="true">
          @for (row of placeholders; track row) {
            <hlm-skeleton class="h-12 w-full" />
          }
        </div>
      }
    </section>
  `,
})
export class Findings implements OnInit {
  protected readonly register = inject(FindingsRegister);
  protected readonly inFlight = new InFlight();
  protected readonly placeholders = [1, 2, 3, 4, 5];
  protected readonly noLongerSyncedSaid = noLongerSyncedSaid;
  protected readonly scoreSaid = scoreSaid;
  protected readonly locale = inject(LOCALE_ID);

  ngOnInit(): Promise<void> {
    return this.register.load();
  }

  /** An RFC 3339 instant, to the minute, in UTC. */
  protected utc(at: string): string {
    const moment = new Date(at).toISOString().slice(0, 16).replace('T', ' ');
    return $localize`${moment}:moment: UTC`;
  }
}
