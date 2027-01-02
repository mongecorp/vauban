import { DecimalPipe } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  inject,
  input,
  LOCALE_ID,
  OnInit,
} from '@angular/core';
import { RouterLink } from '@angular/router';
import { noLongerSyncedSaid } from '@shared/feed';
import { keepInAddress } from '@shared/filters-in-address';
import { NoMatch } from '@shared/no-match';
import { Page } from '@shared/page';
import { Refusal } from '@shared/refusal';
import { scoreSaid } from '@shared/score';
import { SeverityScale } from '@shared/severity-scale';
import { TableImports } from '@shared/table';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmSkeletonImports } from '@spartan-ng/helm/skeleton';
import { AdvisoryFilters } from './components/advisory-filters';
import { KnownAdvisories } from './known-advisories';
import { InFlight, Sending } from '@shared/sending';

/** Advisories: every one the feeds have published, whether or not it reaches what is held. */
@Component({
  selector: 'vb-advisories',
  imports: [
    AdvisoryFilters,
    DecimalPipe,
    HlmButtonImports,
    HlmSkeletonImports,
    NoMatch,
    Page,
    Refusal,
    RouterLink,
    SeverityScale,
    TableImports,
    Sending,
  ],
  providers: [KnownAdvisories],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage class="gap-6">
      <header class="flex flex-col gap-1">
        <h1 id="advisories" class="page-title" i18n>Advisories</h1>
        <p class="text-muted-foreground text-sm" i18n>
          Every advisory your feeds have published, whether or not it affects what you hold. Those
          that do are in <a class="underline" routerLink="/findings">Findings</a>.
        </p>
        @if (known.advisorySet(); as advisorySet) {
          <p class="text-muted-foreground text-sm">
            @if (known.refreshedAt(); as refreshedAt) {
              <ng-container i18n
                >As of
                <a class="underline" [routerLink]="['/advisories', advisorySet]"
                  >advisory set {{ advisorySet }}</a
                >
                · every feed as of {{ moment(refreshedAt) }} or later</ng-container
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
      @if (known.isOffered()) {
        <vb-advisory-filters />
        <div class="flex flex-col gap-1">
          <p class="text-sm" aria-live="polite">{{ known.statement() }}</p>
          <p class="text-muted-foreground min-h-5 text-sm" role="status">
            @if (known.total(); as total) {
              <ng-container i18n>
                {total, plural, =1 {1 advisory} other {{{ total | number }} advisories}}
              </ng-container>
            } @else if (known.total() === null) {
              <ng-container i18n>The total cannot be counted for now.</ng-container>
            }
          </p>
        </div>
      }
      @if (!known.isOffered()) {
        <p class="text-muted-foreground" i18n>The advisories are not offered to you.</p>
      } @else if (known.advisories(); as advisories) {
        @if (advisories.length === 0 && known.clearings().length > 0) {
          <vb-no-match
            said="No advisory matches these filters. A CVE, an id or a package is searched in full."
            i18n-said
            [clearings]="known.clearings()"
            (clear)="known.clear($event)"
          />
        } @else if (advisories.length === 0) {
          <p i18n>No advisory yet: no feed has been synced.</p>
        } @else {
          <div class="overflow-x-auto" role="region" aria-labelledby="advisories" tabindex="0">
            <table vbTable class="min-w-220">
              <thead vbTableHead>
                <tr>
                  <th vbHeaderCell scope="col" class="w-60" i18n>Advisory</th>
                  <th vbHeaderCell scope="col" i18n>Summary</th>
                  <th vbHeaderCell scope="col" class="w-36" i18n>Severity and score</th>
                  <th vbHeaderCell scope="col" class="w-28" i18n>Modified</th>
                  <th vbHeaderCell scope="col" class="w-36" i18n>In what you hold</th>
                </tr>
              </thead>
              <tbody vbTableBody>
                @for (row of advisories; track row.feed + row.advisory) {
                  <tr>
                    <th vbCell scope="row">
                      <a
                        class="font-medium break-words underline"
                        [routerLink]="['/affected', row.advisory]"
                        >{{ row.advisory }}</a
                      >
                      <span class="text-muted-foreground block text-xs">
                        @if (row.cve) {
                          {{ row.cve }} ·
                        }
                        {{ row.feed }}
                      </span>
                      @if (!row.isFeedSynced) {
                        <span class="text-muted-foreground block text-xs">{{
                          noLongerSyncedSaid(row.feed)
                        }}</span>
                      }
                    </th>
                    <td vbCell>
                      <span class="line-clamp-2 break-words">
                        @if (row.isWithdrawn) {
                          <span class="mr-1 rounded border px-1.5 text-xs" i18n
                            >Withdrawn by its feed</span
                          >
                        } @else if (row.isNoLongerListed) {
                          <span class="mr-1 rounded border px-1.5 text-xs" i18n
                            >No longer listed by its feed</span
                          >
                        }
                        @if (row.summary) {
                          {{ row.summary }}
                        } @else {
                          <span class="text-muted-foreground" i18n>No summary stated</span>
                        }
                      </span>
                    </td>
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
                    <td vbCell class="tabular-nums">{{ day(row.modifiedAt) }}</td>
                    <td vbCell class="tabular-nums">
                      @if (row.affectedHoldings > 0) {
                        <ng-container i18n>
                          {row.affectedHoldings, plural,
                            =1 {Found in 1 place}
                            other {Found in {{ row.affectedHoldings | number }} places}
                          }
                        </ng-container>
                      } @else {
                        <span class="text-muted-foreground" i18n>Not found</span>
                      }
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
          @if (known.refusal(); as refusal) {
            <vb-refusal [problem]="refusal" />
          }
          @if (known.more(); as more) {
            <div>
              <button
                hlmBtn
                variant="outline"
                type="button"
                [vbSending]="inFlight.has(more.href)"
                (click)="inFlight.once(more.href, () => known.showMore())"
                i18n
              >
                Show more
              </button>
            </div>
          }
        }
      } @else if (known.refusal(); as refusal) {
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
export class Advisories implements OnInit {
  protected readonly known = inject(KnownAdvisories);
  protected readonly inFlight = new InFlight();
  protected readonly placeholders = [1, 2, 3, 4, 5];
  protected readonly noLongerSyncedSaid = noLongerSyncedSaid;
  protected readonly scoreSaid = scoreSaid;
  protected readonly locale = inject(LOCALE_ID);

  /** The filters the address names, so a link can open the list narrowed. */
  readonly named = input<string>();
  readonly feed = input<string>();

  constructor() {
    keepInAddress(this.known.filters);
  }

  ngOnInit(): Promise<void> {
    return this.known.filter({ named: this.named() ?? '', feed: this.feed() ?? '' });
  }

  protected day(at: string): string {
    return at.slice(0, 10);
  }

  /** An RFC 3339 instant, to the minute, in UTC. */
  protected moment(at: string): string {
    return $localize`${at.slice(0, 16).replace('T', ' ')}:moment: UTC`;
  }
}
