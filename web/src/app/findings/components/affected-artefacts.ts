import { ChangeDetectionStrategy, Component, inject, input, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { components } from '@contract';
import { Refusal } from '@shared/refusal';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmSkeletonImports } from '@spartan-ng/helm/skeleton';
import { AffectedArtefactsReading } from './affected-artefacts-reading';

type Affordance = components['schemas']['Affordance'];
type AffectedArtefactView = components['schemas']['AffectedArtefactView'];

/** Where one advisory is found: each artefact it affects, released first, linking to its page. */
@Component({
  selector: 'vb-affected-artefacts',
  imports: [HlmButtonImports, HlmSkeletonImports, Refusal, RouterLink],
  providers: [AffectedArtefactsReading],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (reading.artefacts(); as artefacts) {
      @if (artefacts.length === 0) {
        <p class="text-muted-foreground" i18n>No artefact it affects is held any more.</p>
      } @else {
        <ul class="flex flex-col gap-2">
          @for (artefact of artefacts; track artefact.digest) {
            <li class="flex flex-col">
              <a
                class="font-mono text-xs break-all underline"
                [routerLink]="['/supply/artefacts', artefact.digest]"
                >{{ artefact.digest }}</a
              >
              <span class="text-muted-foreground text-xs">
                @if (artefact.isReleased) {
                  <ng-container i18n>Released, in {{ repositoriesOf(artefact) }}</ng-container>
                } @else {
                  <ng-container i18n>Held, in {{ repositoriesOf(artefact) }}</ng-container>
                }
              </span>
            </li>
          }
        </ul>
        @if (reading.refusal(); as refusal) {
          <vb-refusal [problem]="refusal" />
        }
        @if (reading.more()) {
          <div>
            <button
              hlmBtn
              variant="outline"
              size="sm"
              type="button"
              (click)="reading.showMore()"
              i18n
            >
              Show more affected
            </button>
          </div>
        }
      }
    } @else if (reading.refusal(); as refusal) {
      <vb-refusal [problem]="refusal" />
    } @else {
      <div
        class="flex flex-col gap-2"
        aria-busy="true"
        i18n-aria-label
        aria-label="Reading what it affects"
      >
        <hlm-skeleton class="h-4 w-2/3" />
        <hlm-skeleton class="h-4 w-1/2" />
      </div>
    }
  `,
})
export class AffectedArtefacts implements OnInit {
  public readonly link = input.required<Affordance>();
  protected readonly reading = inject(AffectedArtefactsReading);

  ngOnInit(): Promise<void> {
    return this.reading.read(this.link());
  }

  /** Each repository holding it once, though it may be held there as several versions. */
  protected repositoriesOf({ placements }: AffectedArtefactView): string {
    return [...new Set(placements.map((placement) => placement.repository))].join(', ');
  }
}
