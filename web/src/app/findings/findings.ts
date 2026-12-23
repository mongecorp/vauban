import { ChangeDetectionStrategy, Component, inject, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideCircleCheck, lucideCircleMinus } from '@ng-icons/lucide';
import { DegradedBanners } from '@shared/degraded-banners';
import { NoMatch } from '@shared/no-match';
import { Refusal } from '@shared/refusal';
import { severitySaid } from '@shared/severity';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmSkeletonImports } from '@spartan-ng/helm/skeleton';
import { AffectedArtefacts } from './components/affected-artefacts';
import { FindingFilters } from './components/finding-filters';
import { FindingsTotal } from './components/findings-total';
import { FindingsRegister } from './findings-register';

/** Findings: each advisory found where something is held, the most released first. */
@Component({
  selector: 'vb-findings',
  imports: [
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
  ],
  providers: [FindingsRegister, provideIcons({ lucideCircleCheck, lucideCircleMinus })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <vb-degraded-banners [degraded]="register.staleFeeds()" />
    <section class="flex flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Findings</h1>
        <p class="text-muted-foreground" i18n>One row per advisory, the most released first.</p>
        @if (register.advisorySet(); as advisorySet) {
          <p class="text-muted-foreground text-sm">
            @if (register.refreshedAt(); as refreshedAt) {
              <ng-container i18n
                >As of
                <a class="underline" [routerLink]="['/supply/advisories', advisorySet]"
                  >advisory set {{ advisorySet }}</a
                >
                · every feed refreshed since {{ utc(refreshedAt) }}</ng-container
              >
            } @else {
              <ng-container i18n
                >As of
                <a class="underline" [routerLink]="['/supply/advisories', advisorySet]"
                  >advisory set {{ advisorySet }}</a
                >
                · no feed has synced yet</ng-container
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
            No findings across the repositories you can read, as of advisory set
            {{ register.advisorySet() }}.
          </p>
        } @else {
          <p class="text-muted-foreground text-sm" i18n>
            Counted where held: an artefact in three repositories counts three times.
          </p>
          <table class="w-full text-sm">
            <thead>
              <tr class="border-b text-left">
                <th scope="col" class="py-2 pr-3 font-medium" i18n>Advisory</th>
                <th scope="col" class="py-2 pr-3 font-medium" i18n>Severity</th>
                <th scope="col" class="py-2 pr-3 text-right font-medium" i18n>Held</th>
                <th scope="col" class="py-2 pr-3 text-right font-medium" i18n>Released</th>
                <th scope="col" class="py-2 pr-3 font-medium" i18n>Fix</th>
                <th scope="col" class="py-2 text-right font-medium" i18n>Waived</th>
              </tr>
            </thead>
            <tbody>
              @for (row of advisories; track row.feed + row.advisory) {
                <tr class="border-b align-top">
                  <th scope="row" class="py-2 pr-3 text-left font-normal">
                    @if (row.links.affected) {
                      <button
                        type="button"
                        class="text-left underline-offset-4 hover:underline"
                        [attr.aria-expanded]="register.isExpanded(row)"
                        (click)="register.toggle(row)"
                      >
                        <span class="font-medium">{{ row.advisory }}</span>
                        <span class="text-muted-foreground block text-xs"> {{ row.feed }}</span>
                      </button>
                    } @else {
                      <span class="font-medium">{{ row.advisory }}</span>
                      <span class="text-muted-foreground block text-xs"> {{ row.feed }}</span>
                    }
                    @if (row.firstFoundIn && row.firstFoundIn === register.advisorySet()) {
                      <span class="mt-1 block w-fit rounded border px-1.5 text-xs" i18n>
                        New in advisory set {{ row.firstFoundIn }}
                      </span>
                    } @else if (row.firstFoundIn) {
                      <span class="text-muted-foreground block text-xs" i18n>
                        First found in advisory set {{ row.firstFoundIn }}
                      </span>
                    } @else {
                      <span class="text-muted-foreground block text-xs" i18n>
                        First found in an advisory set not recorded
                      </span>
                    }
                  </th>
                  <td class="py-2 pr-3">
                    @if (row.severity) {
                      <span class="rounded border px-1.5 text-xs">{{
                        severitySaid(row.severity)
                      }}</span>
                    } @else {
                      <span class="text-muted-foreground" i18n>Not stated</span>
                    }
                  </td>
                  <td class="py-2 pr-3 text-right tabular-nums">{{ row.affectedHoldings }}</td>
                  <td class="py-2 pr-3 text-right tabular-nums">{{ row.released }}</td>
                  <td class="py-2 pr-3">
                    @if (row.isFixAvailable) {
                      <span class="inline-flex items-center gap-1"
                        ><ng-icon name="lucideCircleCheck" aria-hidden="true" /><span i18n
                          >Published</span
                        ></span
                      >
                    } @else {
                      <span class="inline-flex items-center gap-1"
                        ><ng-icon name="lucideCircleMinus" aria-hidden="true" /><span i18n
                          >None published</span
                        ></span
                      >
                    }
                  </td>
                  <td class="py-2 text-right tabular-nums" i18n>
                    {{ row.waived }} waived of {{ row.released }} released
                  </td>
                </tr>
                @if (row.links.affected && register.isExpanded(row)) {
                  <tr class="border-b">
                    <td colspan="6" class="py-2 pl-4">
                      <vb-affected-artefacts [link]="row.links.affected" />
                    </td>
                  </tr>
                }
              }
            </tbody>
          </table>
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
                (click)="register.readFromTheStart()"
                i18n
              >
                Read from the start, as of advisory set {{ newerSet }}
              </button>
            </div>
          } @else if (register.more()) {
            <div>
              <button hlmBtn variant="outline" type="button" (click)="register.showMore()" i18n>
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
  protected readonly placeholders = [1, 2, 3, 4, 5];
  protected readonly severitySaid = severitySaid;

  ngOnInit(): Promise<void> {
    return this.register.load();
  }

  /** An RFC 3339 instant, to the minute, in UTC. */
  protected utc(at: string): string {
    const moment = new Date(at).toISOString().slice(0, 16).replace('T', ' ');
    return $localize`${moment}:moment: UTC`;
  }
}
