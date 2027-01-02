import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  inject,
  Injector,
  input,
  OnInit,
  viewChild,
} from '@angular/core';
import { RouterLink } from '@angular/router';
import { keepInAddress } from '@shared/filters-in-address';
import { Drawing } from '@shared/drawing';
import { ListStatement } from '@shared/list-statement';
import { NoMatch } from '@shared/no-match';
import { Refusal } from '@shared/refusal';
import { Snippet } from '@shared/snippet';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmSkeletonImports } from '@spartan-ng/helm/skeleton';
import { AvailableArtefacts, NO_FILTERS } from './available-artefacts';
import { ArtefactFilters } from './components/artefact-filters';
import { ArtefactRows } from './components/artefact-rows';
import { Page } from '@shared/page';
import { InFlight, Sending } from '@shared/sending';

/** Artefacts: what is available in Vauban. */
@Component({
  selector: 'vb-artefacts',
  imports: [
    Drawing,
    Page,
    ArtefactFilters,
    ArtefactRows,
    ListStatement,
    HlmButtonImports,
    HlmSkeletonImports,
    NoMatch,
    RouterLink,
    Refusal,
    Snippet,
    Sending,
  ],
  providers: [AvailableArtefacts],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex flex-1 flex-col' },
  template: `
    <section vbPage class="flex-1 gap-6">
      <header class="flex flex-col gap-1">
        <h1 class="page-title" i18n>Artefacts</h1>
        <p class="text-muted-foreground text-sm" i18n>
          What is available in Vauban, newest push first.
        </p>
      </header>
      @if (available.isServed()) {
        <vb-artefact-filters />
        <div class="flex flex-col gap-2">
          <vb-list-statement
            [statement]="available.statement()"
            [refused]="available.notKnown()"
            (clear)="available.clear($event)"
          />
          <div class="flex flex-wrap items-center gap-3">
            <p role="status" aria-label="Artefacts left out" i18n-aria-label class="text-sm">
              @if (available.pendingLeftOut() > 0) {
                <ng-container i18n>
                  {available.pendingLeftOut(), plural,
                    =1 {
                      1 artefact not judged yet is left out of this page. Narrow to Pending to see
                      it.
                    }
                    other {
                      {{ available.pendingLeftOut() }} artefacts not judged yet are left out of this
                      page. Narrow to Pending to see them.
                    }
                  }
                </ng-container>
              }
            </p>
            @if (available.pendingLeftOut() > 0) {
              <button
                hlmBtn
                variant="outline"
                size="sm"
                type="button"
                (click)="narrowToPending()"
                i18n
              >
                Narrow to Pending
              </button>
            }
          </div>
        </div>
        @if (available.refusal(); as refusal) {
          @if (available.notKnown().length === 0) {
            <vb-refusal [problem]="refusal" />
          }
        } @else if (available.artefacts(); as artefacts) {
          @if (artefacts.length > 0) {
            <vb-artefact-rows [artefacts]="artefacts" />
          } @else if (available.more()) {
            <p class="text-muted-foreground text-sm" i18n>
              None found in what was read so far; more may follow.
            </p>
          } @else if (available.isNarrowed()) {
            <vb-no-match
              said="No artefact matches these filters."
              i18n-said
              [clearings]="available.clearings()"
              (clear)="available.clear($event)"
            />
          } @else {
            <div class="ruled flex max-w-xl flex-col gap-3 *:first:mt-3">
              @if (available.isPushOffered()) {
                <p class="font-semibold" i18n>
                  Nothing you may read has been pushed yet. Log in, then push an image:
                </p>
                <vb-snippet [text]="available.login()" names="the login command" i18n-names />
                <vb-snippet [text]="available.push()" names="the push command" i18n-names />
              } @else {
                <p class="font-semibold" i18n>Nothing you may read has been pushed yet.</p>
                @if (available.isGetSetUpOffered()) {
                  <p i18n>
                    <a routerLink="/settings/tokens" class="underline">Get set up</a> shows how to
                    point Docker, npm and Maven at Vauban.
                  </p>
                }
              }
            </div>
            <vb-drawing name="road" class="mt-auto ml-auto w-full max-w-190" />
          }
          @if (available.more(); as more) {
            <div>
              <button
                hlmBtn
                variant="outline"
                type="button"
                [vbSending]="inFlight.has(more.href)"
                (click)="inFlight.once(more.href, () => available.showMore())"
                i18n
              >
                Show more
              </button>
            </div>
          }
        } @else {
          <div class="flex flex-col gap-2" aria-hidden="true">
            @for (row of placeholders; track row) {
              <hlm-skeleton class="h-16 w-full" />
            }
          </div>
        }
      } @else {
        <p class="text-muted-foreground text-sm" i18n>This install serves no artefacts.</p>
      }
    </section>
  `,
})
export class Artefacts implements OnInit {
  private readonly injector = inject(Injector);
  private readonly statement = viewChild.required(ListStatement);

  protected readonly available = inject(AvailableArtefacts);
  protected readonly inFlight = new InFlight();

  protected readonly placeholders = [1, 2, 3, 4, 5];

  /** The filters the address names, so a link can open the list narrowed. */
  readonly q = input<string>();
  readonly repository = input<string>();
  readonly ecosystem = input<string>();
  readonly verdict = input<string>();
  readonly composition = input<string>();
  readonly signed = input<string>();

  constructor() {
    keepInAddress(this.available.filters);
  }

  protected async narrowToPending() {
    this.statement().hush();
    await this.available.narrowToPending();
    afterNextRender(() => this.statement().focus(), { injector: this.injector });
  }

  ngOnInit(): Promise<void> {
    return this.available.load({
      ...NO_FILTERS,
      q: this.q() ?? '',
      repository: this.repository() ?? '',
      ecosystem: this.ecosystem() ?? '',
      verdict: this.verdict() ?? '',
      composition: this.composition() ?? '',
      signed: this.signed() ?? '',
    });
  }
}
