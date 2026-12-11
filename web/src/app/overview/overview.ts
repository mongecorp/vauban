import { ChangeDetectionStrategy, Component, inject, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { PlatformToday } from './platform-today';

/** Overview: how the platform is working today, and what changed since yesterday. */
@Component({
  selector: 'vb-overview',
  imports: [RouterLink],
  providers: [PlatformToday],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex max-w-3xl flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Overview</h1>
        <p class="text-muted-foreground" i18n>How is my platform working today?</p>
      </header>
      <div role="status" aria-live="polite" class="flex flex-col gap-2">
        @if (today.isUnreadable()) {
          <p i18n>How the platform is working cannot be read for now.</p>
        }
        @for (degraded of today.degraded(); track degraded) {
          <p class="rounded-md border p-3 text-sm">
            <span aria-hidden="true">⚠ </span>{{ degraded }}
          </p>
        }
      </div>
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
      @if (today.isFreshInstall()) {
        <p class="text-sm" i18n>
          A fresh install?
          <a class="underline" routerLink="/supply/start">Get started</a>
        </p>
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
          <ul class="flex flex-col divide-y rounded-md border text-sm">
            <li class="flex flex-wrap items-baseline justify-between gap-2 p-3">
              <span i18n>{{ changes.ingested }} artefacts ingested</span>
              <a class="underline" routerLink="/supply/artefacts" i18n>See them</a>
            </li>
            <li class="flex flex-wrap items-baseline justify-between gap-2 p-3">
              <span i18n
                >{{ changes.compositionUndetermined }} ingested with composition undetermined</span
              >
              <a
                class="underline"
                routerLink="/supply/artefacts"
                [queryParams]="{ composition: 'undetermined' }"
                i18n
                >Why?</a
              >
            </li>
            <li class="flex flex-wrap items-baseline justify-between gap-2 p-3">
              <span i18n
                >{{ changes.becameNonCompliant }} released artefacts became non-compliant</span
              >
              @if (today.becameNonCompliantAt(); as at) {
                <a class="underline" [routerLink]="at" i18n>See which</a>
              } @else {
                <a
                  class="underline"
                  routerLink="/supply/artefacts"
                  [queryParams]="{ verdict: 'non-compliant' }"
                  i18n
                  >See which</a
                >
              }
            </li>
            <li class="flex flex-wrap items-baseline justify-between gap-2 p-3">
              <span i18n>{{ changes.promotionsRefused }} promotions refused</span>
              <a
                class="underline"
                routerLink="/supply/audit"
                [queryParams]="{ action: 'promote' }"
                i18n
                >See promotions</a
              >
            </li>
            <li class="flex flex-wrap items-baseline justify-between gap-2 p-3">
              <span i18n>{{ changes.waiversExpiring }} waivers expiring soon</span>
              <a class="underline" routerLink="/supply/waivers" i18n>Review</a>
            </li>
          </ul>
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
