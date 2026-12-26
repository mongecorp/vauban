import { ChangeDetectionStrategy, Component, inject, OnInit } from '@angular/core';
import { Refusal } from '@shared/refusal';
import { CacheActivity } from './cache-activity';
import { Page } from '@shared/page';

/** Storage and cache: what the read cache did, never how full it is. */
@Component({
  selector: 'vb-storage-and-cache',
  imports: [Page, Refusal],
  providers: [CacheActivity],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage reading class="gap-8">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Storage and cache</h1>
        <p class="text-muted-foreground text-sm" i18n>
          What the read cache did for the pulls it served.
        </p>
      </header>
      @if (!activity.isOffered()) {
        <p class="text-muted-foreground" i18n>
          This install offers no storage or cache signals to read.
        </p>
      }
      @if (activity.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (activity.signals(); as signals) {
        <section aria-labelledby="read-cache" class="flex flex-col gap-3">
          <h2 id="read-cache" class="text-muted-foreground text-xs font-semibold uppercase" i18n>
            Read cache
          </h2>
          <p class="text-sm" i18n>Over the last {{ signals.hours }} hours, across every replica:</p>
          <dl class="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-2 text-sm">
            <dt class="text-muted-foreground" i18n>Hits</dt>
            <dd i18n>{{ signals.hits }} reads served from the cache</dd>
            <dt class="text-muted-foreground" i18n>Evictions</dt>
            <dd i18n>{{ signals.evictions }} entries evicted to admit others</dd>
            <dt class="text-muted-foreground" i18n>Bypasses</dt>
            <dd i18n>{{ signals.bypasses }} reads served around a cache error</dd>
          </dl>
          <p class="text-muted-foreground text-sm" i18n>
            How full the cache is is not shown: a full cache is a healthy one.
          </p>
        </section>
      }
    </section>
  `,
})
export class StorageAndCache implements OnInit {
  protected readonly activity = inject(CacheActivity);

  ngOnInit(): void {
    void this.activity.load();
  }
}
