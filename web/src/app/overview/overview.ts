import { ChangeDetectionStrategy, Component, inject, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideTriangleAlert } from '@ng-icons/lucide';
import { Banner } from '@shared/banner';
import { Refusal } from '@shared/refusal';
import { PlatformToday } from './platform-today';

/** Overview: how the platform is working today, and what changed since yesterday. */
@Component({
  selector: 'vb-overview',
  imports: [Banner, NgIcon, Refusal, RouterLink],
  providers: [PlatformToday, provideIcons({ lucideTriangleAlert })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div role="status" aria-live="polite">
      @for (degraded of today.degraded(); track degraded.layer) {
        <vb-banner [title]="degraded.title" (putOff)="today.putOffBanner(degraded.layer)">
          <ng-icon bannerSign name="lucideTriangleAlert" class="mt-0.5" aria-hidden="true" />
          <p class="max-w-[72ch]">{{ degraded.stillWorks }}</p>
        </vb-banner>
      }
    </div>
    <section class="flex max-w-3xl flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Overview</h1>
        <p class="text-muted-foreground" i18n>How is my platform working today?</p>
      </header>
      @if (today.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (today.signals().length) {
        <ul
          aria-label="Health"
          i18n-aria-label
          class="flex flex-wrap gap-x-6 gap-y-2 rounded-md border p-4 text-sm"
        >
          @for (signal of today.signals(); track signal.sentence) {
            <li [class.font-semibold]="signal.isBreaching">
              <span aria-hidden="true">{{ signal.isBreaching ? '⚠' : '✓' }}</span>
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
            <ul class="flex flex-col divide-y rounded-md border text-sm">
              @for (change of changes; track change.sentence) {
                <li class="flex items-baseline gap-2 p-3">
                  <span class="w-[1.25em] shrink-0 font-bold" aria-hidden="true">{{
                    change.sign
                  }}</span>
                  <span class="flex-1">{{ change.sentence }}</span>
                  <a
                    class="underline"
                    [routerLink]="change.resolution.route"
                    [queryParams]="change.resolution.query"
                    >{{ change.resolution.label }}</a
                  >
                </li>
              }
            </ul>
          } @else {
            <p class="flex flex-wrap gap-x-1 rounded-md border p-3 text-sm">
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
