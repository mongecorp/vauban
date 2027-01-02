import { ChangeDetectionStrategy, Component, inject, input, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { components } from '@contract';
import { repositoriesOf } from '@shared/named';
import { Refusal } from '@shared/refusal';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmSkeletonImports } from '@spartan-ng/helm/skeleton';
import { AffectedArtefactsReading } from './affected-artefacts-reading';
import { InFlight, Sending } from '@shared/sending';

type Affordance = components['schemas']['Affordance'];

/** Where one advisory is found: each artefact it affects, released first, linking to its page. */
@Component({
  selector: 'vb-affected-artefacts',
  imports: [HlmButtonImports, HlmSkeletonImports, Refusal, RouterLink, Sending],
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
                [routerLink]="['/artefacts', artefact.digest]"
                >{{ artefact.digest }}</a
              >
              <span class="text-muted-foreground text-xs">
                @if (artefact.isReleased) {
                  <ng-container i18n
                    >Released, in {{ repositoriesOf(artefact.placements) }}</ng-container
                  >
                } @else {
                  <ng-container i18n
                    >Held, in {{ repositoriesOf(artefact.placements) }}</ng-container
                  >
                }
              </span>
            </li>
          }
        </ul>
        @if (reading.refusal(); as refusal) {
          <vb-refusal [problem]="refusal" />
        }
        @if (reading.more(); as more) {
          <div>
            <button
              hlmBtn
              variant="outline"
              size="sm"
              type="button"
              [vbSending]="inFlight.has(more.href)"
              (click)="inFlight.once(more.href, () => reading.showMore())"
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
  protected readonly inFlight = new InFlight();
  protected readonly repositoriesOf = repositoriesOf;

  ngOnInit(): Promise<void> {
    return this.reading.read(this.link());
  }
}
