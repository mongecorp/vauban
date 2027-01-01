import { DecimalPipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, effect, inject, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Refusal } from '@shared/refusal';
import { AdvisorySetPage } from './advisory-set-page';
import { Page } from '@shared/page';

/** Advisory set: what changed, and what it did to us. */
@Component({
  selector: 'vb-advisory-set',
  imports: [Page, DecimalPipe, Refusal, RouterLink],
  providers: [AdvisorySetPage],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage class="gap-6">
      <header class="flex flex-col gap-1">
        <h1 class="page-title" i18n>Advisory set {{ version() }}</h1>
        @if (page.changes(); as changes) {
          <p class="text-muted-foreground text-sm" i18n>
            @if (changes.previous > 0) {
              What changed across every feed since advisory set {{ changes.previous }}.
            } @else {
              The first advisory set this install committed.
            }
          </p>
        }
        <p class="text-sm">
          <a class="underline underline-offset-4" routerLink="/advisories" i18n
            >See every advisory</a
          >
        </p>
      </header>
      @if (page.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (page.changes(); as changes) {
        <section aria-labelledby="became" class="flex flex-col gap-2">
          <h2 id="became" class="section-title" i18n>Released artefacts it made non-compliant</h2>
          @if (changes.becameNonCompliant.length > 0) {
            <ul class="flex flex-col ruled divide-y border-b">
              @for (became of changes.becameNonCompliant; track became.denialReference) {
                <li class="flex flex-wrap items-center gap-2 py-3 text-sm">
                  <span class="font-medium">{{ became.repository }}</span>
                  <a
                    class="font-mono text-xs underline"
                    [title]="became.artefactDigest"
                    [routerLink]="['/artefacts', became.artefactDigest]"
                    >{{ became.artefactDigest.slice(0, 'sha256:'.length + 12) }}</a
                  >
                  <span i18n>refused by rule {{ became.rule }}</span>
                  <a
                    class="ml-auto underline underline-offset-4"
                    [routerLink]="'/denials/' + became.denialReference"
                    i18n
                    >See the refusal</a
                  >
                </li>
              }
            </ul>
          } @else {
            <p class="text-sm" i18n>No released artefact became non-compliant under it.</p>
          }
        </section>
        <section aria-labelledby="changed" class="flex flex-col gap-2">
          <h2 id="changed" class="section-title" i18n>Advisories it changed</h2>
          @if (changes.changedAdvisories.length > 0) {
            <ul class="flex flex-col ruled divide-y border-b">
              @for (advisory of changes.changedAdvisories; track advisory.feed + advisory.id) {
                <li class="flex flex-wrap gap-2 py-3 text-sm">
                  <a class="font-medium underline" [routerLink]="['/affected', advisory.id]">{{
                    advisory.id
                  }}</a>
                  <span class="text-muted-foreground">{{ advisory.feed }}</span>
                </li>
              }
              @if (page.unlistedAdvisories() > 0) {
                <li
                  class="text-muted-foreground py-3 text-sm"
                  i18n="@@advisorySet.unlistedAdvisories"
                >
                  {page.unlistedAdvisories(), plural,
                    =1 {and 1 more advisory, not listed here}
                    other {
                      and {{ page.unlistedAdvisories() | number }} more advisories, not listed here
                    }
                  }
                </li>
              }
            </ul>
          } @else {
            <p class="text-sm" i18n>It changed no advisory.</p>
          }
        </section>
      }
      @if (page.feeds(); as feeds) {
        <section aria-labelledby="feeds" class="flex flex-col gap-2">
          <h2 id="feeds" class="section-title" i18n>Feeds</h2>
          <ul class="flex flex-col ruled divide-y border-b">
            @for (feed of feeds; track feed.name) {
              <li class="py-3 text-sm" i18n>
                {{ feed.name }}, advisories as of {{ moment(feed.lastRefreshedAt) }}
              </li>
            }
          </ul>
        </section>
      }
    </section>
  `,
})
export class AdvisorySet {
  protected readonly page = inject(AdvisorySetPage);

  public readonly version = input.required<string>();

  constructor() {
    effect(() => void this.page.load(this.version()));
  }

  protected moment(at: string): string {
    return $localize`${at.slice(0, 16).replace('T', ' ')}:moment: UTC`;
  }
}
