import { ChangeDetectionStrategy, Component, inject, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DegradedBanners } from '@shared/degraded-banners';
import { Refusal } from '@shared/refusal';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { PlatformToday } from './platform-today';
import { Page } from '@shared/page';

/** Overview: how the platform is working today, and what changed since yesterday. */
@Component({
  selector: 'vb-overview',
  imports: [Page, DegradedBanners, HlmButtonImports, Refusal, RouterLink],
  providers: [PlatformToday],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <vb-degraded-banners [degraded]="today.degraded()" />
    <section vbPage class="gap-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Overview</h1>
        <p class="text-muted-foreground text-sm" i18n>How is my platform working today?</p>
      </header>
      @if (today.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (today.signals().length) {
        <ul
          aria-label="Health"
          i18n-aria-label
          class="grid gap-3 text-sm sm:grid-cols-2 xl:grid-cols-4"
        >
          @for (signal of today.signals(); track signal.sentence) {
            <li
              class="rounded-lg border p-4"
              [class.font-semibold]="signal.isBreaching"
              [class.border-undetermined-border]="signal.isBreaching"
              [class.bg-undetermined-surface]="signal.isBreaching"
              [class.text-undetermined]="signal.isBreaching"
            >
              <span
                class="font-bold"
                [class.text-compliant]="!signal.isBreaching"
                aria-hidden="true"
                >{{ signal.isBreaching ? '⚠' : '✓' }}</span
              >
              {{ signal.sentence }}
              @if (signal.resolution; as resolution) {
                <a
                  class="font-normal underline"
                  [routerLink]="resolution.route"
                  [queryParams]="resolution.query"
                  >{{ resolution.label }}</a
                >
              }
            </li>
          }
        </ul>
      }
      @if (today.changes(); as changes) {
        <section aria-labelledby="since-yesterday" class="flex flex-col gap-3">
          <h2
            id="since-yesterday"
            class="text-muted-foreground text-xs font-semibold uppercase"
            i18n
          >
            Since yesterday
          </h2>
          @if (changes.length) {
            <ul class="flex flex-col divide-y rounded-lg border text-sm">
              @for (change of changes; track change.sentence) {
                <li class="flex items-center gap-3 p-4">
                  <span
                    class="w-[1.25em] shrink-0 font-bold"
                    [class.text-refused]="change.sign === '✕'"
                    [class.text-undetermined]="change.sign === '⚠'"
                    [class.text-compliant]="change.sign === '✓'"
                    aria-hidden="true"
                    >{{ change.sign }}</span
                  >
                  <span class="flex-1 font-semibold">{{ change.sentence }}</span>
                  <a
                    hlmBtn
                    variant="outline"
                    size="sm"
                    [routerLink]="change.resolution.route"
                    [queryParams]="change.resolution.query"
                    >{{ change.resolution.label }}</a
                  >
                </li>
              }
            </ul>
          } @else {
            <p class="flex flex-wrap gap-x-1 rounded-lg border p-4 text-sm">
              <span i18n>Nothing changed since yesterday.</span>
              @if (today.isGetStartedOffered()) {
                <a class="underline" routerLink="/supply/start" i18n>Get started</a>
              }
            </p>
          }
        </section>
      }
    </section>
  `,
})
export class Overview implements OnInit {
  protected readonly today = inject(PlatformToday);

  ngOnInit(): void {
    void this.today.load();
  }
}
