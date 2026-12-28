import { ChangeDetectionStrategy, Component, inject, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DegradedBanners } from '@shared/degraded-banners';
import { Drawing } from '@shared/drawing';
import { Refusal } from '@shared/refusal';
import { Sign } from '@shared/sign';
import { PlatformToday } from './platform-today';
import { Page } from '@shared/page';

/** Overview: how the platform is working today, and what changed since yesterday. */
@Component({
  selector: 'vb-overview',
  imports: [Page, DegradedBanners, Drawing, Refusal, RouterLink, Sign],
  providers: [PlatformToday],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <vb-degraded-banners [degraded]="today.degraded()" />
    <section vbPage class="gap-6">
      <header class="flex flex-col gap-1">
        <h1 class="page-title" i18n>Overview</h1>
        <p class="text-muted-foreground text-sm" i18n>How is my platform working today?</p>
      </header>
      @if (today.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (today.signals().length) {
        <section aria-labelledby="health" class="flex flex-col gap-3">
          <h2 id="health" [class]="today.isBreaching() ? 'section-title' : 'sr-only'" i18n>
            Health
          </h2>
          <ul
            aria-labelledby="health"
            class="relative z-1 text-sm"
            [class]="
              today.isBreaching() ? 'ruled divide-y border-b' : 'flex flex-col gap-2 xl:max-w-[42%]'
            "
          >
            @for (signal of today.signals(); track signal.sentence) {
              <li
                class="flex items-start gap-3"
                [class.py-3]="today.isBreaching()"
                [class.font-semibold]="signal.isBreaching"
              >
                <vb-sign
                  class="mt-0.5"
                  [name]="signal.isBreaching ? 'signAttention' : 'signCheck'"
                />
                <span class="flex-1">{{ signal.sentence }}</span>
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
        </section>
        @if (!today.isBreaching()) {
          <div class="-mx-6 overflow-hidden max-sm:hidden lg:-mx-10 xl:-mt-[10%]">
            <vb-drawing name="muraille" class="w-[150%] -ml-[28%] xl:ml-0 xl:w-full" />
          </div>
        }
      }
      @if (today.changes(); as changes) {
        <section aria-labelledby="since-yesterday" class="flex flex-col gap-3">
          <h2 id="since-yesterday" class="section-title" i18n>Since yesterday</h2>
          @if (changes.length) {
            <ul class="flex flex-col ruled divide-y border-b text-sm">
              @for (change of changes; track change.sentence) {
                <li class="flex items-center gap-3 py-4">
                  <vb-sign [name]="change.sign" />
                  <span class="flex-1 font-semibold">{{ change.sentence }}</span>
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
            <div class="ruled border-b pb-3">
              <p class="mt-3 flex flex-wrap gap-x-1 text-sm">
                <span i18n>Nothing changed since yesterday.</span>
                @if (today.isGetStartedOffered()) {
                  <a class="underline" routerLink="/supply/start" i18n>Get started</a>
                }
              </p>
            </div>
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
