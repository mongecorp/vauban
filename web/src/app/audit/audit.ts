import { ChangeDetectionStrategy, Component, inject, OnInit } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { NoMatch } from '@shared/no-match';
import { Refusal } from '@shared/refusal';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmSkeletonImports } from '@spartan-ng/helm/skeleton';
import { AuditRecords } from './audit-record.service';
import { AuditFilters } from './components/audit-filters';
import { AuditTable } from './components/audit-table';
import { Page } from '@shared/page';
import { InFlight, Sending } from '@shared/sending';

/** Audit: who did what, on whose authority, and how it ended. */
@Component({
  selector: 'vb-audit',
  imports: [
    Page,
    AuditFilters,
    AuditTable,
    HlmButtonImports,
    HlmSkeletonImports,
    NoMatch,
    Refusal,
    Sending,
  ],
  providers: [AuditRecords],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage class="gap-6">
      <header class="flex flex-wrap items-start justify-between gap-3">
        <div class="flex flex-col gap-1">
          <h1 class="page-title" i18n>Audit</h1>
          <p class="text-muted-foreground text-sm" i18n>
            Who did what, on whose authority, and how it ended.
          </p>
        </div>
        @if (record.isServed()) {
          @if (record.export(); as offered) {
            <a hlmBtn variant="outline" [href]="offered.href" download i18n>Export as CSV</a>
          }
        }
      </header>
      @if (record.isServed()) {
        <vb-audit-filters />
        <p class="text-sm" aria-live="polite">{{ record.statement() }}</p>
        @if (record.refusal(); as refusal) {
          <vb-refusal [problem]="refusal" />
        } @else if (record.records(); as records) {
          @if (records.length > 0) {
            <vb-audit-table [records]="records" />
            @if (record.older(); as more) {
              <div>
                <button
                  hlmBtn
                  variant="outline"
                  type="button"
                  [vbSending]="inFlight.has(more.href)"
                  (click)="inFlight.once(more.href, () => record.showOlder())"
                  i18n
                >
                  Show older records
                </button>
              </div>
            }
          } @else {
            <vb-no-match
              said="No record matches these filters."
              i18n-said
              [clearings]="record.clearings()"
              (clear)="record.clear($event)"
            />
          }
        } @else {
          <div class="flex flex-col gap-2" aria-hidden="true">
            @for (row of placeholders; track row) {
              <hlm-skeleton class="h-10 w-full" />
            }
          </div>
        }
      } @else {
        <p class="text-muted-foreground text-sm" i18n>No audit record is open to you.</p>
      }
    </section>
  `,
})
export class Audit implements OnInit {
  protected readonly record = inject(AuditRecords);
  protected readonly inFlight = new InFlight();
  private readonly route = inject(ActivatedRoute);

  protected readonly placeholders = [1, 2, 3, 4, 5];

  ngOnInit(): Promise<void> {
    return this.record.load(this.route.snapshot.queryParamMap);
  }
}
