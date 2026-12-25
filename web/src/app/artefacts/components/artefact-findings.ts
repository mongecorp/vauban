import { ChangeDetectionStrategy, Component, inject, input, LOCALE_ID } from '@angular/core';
import { RouterLink } from '@angular/router';
import { components } from '@contract';
import { noLongerSyncedSaid } from '@shared/feed';
import { scoreSaid } from '@shared/score';
import { severitySaid } from '@shared/severity';
import { isPartlyUncompared, noFindingSaid, uncomparedSaid } from '../comparison';

type ComparisonView = components['schemas']['ComparisonView'];
type FindingView = components['schemas']['FindingView'];

/** Each advisory that affects the artefact, where, and how to fix it. */
@Component({
  selector: 'vb-artefact-findings',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (findings().length > 0) {
      <ul class="flex flex-col divide-y rounded-md border">
        @for (finding of findings(); track finding.advisory + finding.component + finding.path) {
          <li class="flex flex-col gap-1 p-3 text-sm">
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-medium">{{ finding.advisory }}</span>
              @if (finding.severity) {
                <span class="rounded border px-1.5 text-xs">{{
                  severitySaid(finding.severity)
                }}</span>
              }
              @if (scoreSaid(finding.score, finding.isScoreStated, locale); as score) {
                <span class="text-muted-foreground text-xs">{{ score }}</span>
              }
              @if (finding.cve) {
                <span class="text-muted-foreground" i18n="@@finding.aboutCve"
                  >about
                  <a class="underline" [routerLink]="['/supply/affected', finding.cve]">{{
                    finding.cve
                  }}</a></span
                >
              }
            </div>
            @if (!finding.isFeedSynced) {
              <p class="text-muted-foreground text-xs">{{ noLongerSyncedSaid(finding.feed) }}</p>
            }
            <p class="font-mono text-xs break-all">{{ finding.component }}</p>
            @if (!finding.isVersionCompared) {
              <p i18n>Its version could not be compared with the advisory, so it may be affected</p>
            }
            @if (finding.fixedVersion) {
              <p i18n>Fixed in {{ finding.fixedVersion }}</p>
            } @else {
              <p i18n>No fixed version is known yet</p>
            }
          </li>
        }
      </ul>
      @if (partlyUncompared(); as comparison) {
        <p class="text-sm">{{ uncomparedSaid(comparison, locale) }}</p>
      }
    } @else if (partlyUncompared(); as comparison) {
      <p class="text-sm">{{ noFindingSaid(comparison, locale) }}</p>
    } @else {
      @if (asOf(); as advisorySet) {
        <p class="text-sm" i18n>
          No known advisory affects it, as of
          <a
            class="underline"
            [routerLink]="['/supply/advisories', advisorySet]"
            [attr.aria-label]="readAgainst(advisorySet)"
            >advisory set {{ advisorySet }}</a
          >.
        </p>
      } @else {
        <p class="text-sm" i18n>No known advisory affects it.</p>
      }
    }
  `,
})
export class ArtefactFindings {
  protected readonly locale = inject(LOCALE_ID);

  public readonly findings = input.required<FindingView[]>();
  /** How many of its components were compared with an advisory, when the server says. */
  public readonly comparison = input<ComparisonView>();
  /** The advisory set the findings are read under, when the frame names it. */
  public readonly asOf = input<number>();

  protected readonly noLongerSyncedSaid = noLongerSyncedSaid;
  protected readonly scoreSaid = scoreSaid;
  protected readonly severitySaid = severitySaid;
  protected readonly noFindingSaid = noFindingSaid;
  protected readonly uncomparedSaid = uncomparedSaid;

  protected partlyUncompared(): ComparisonView | undefined {
    const comparison = this.comparison();
    return isPartlyUncompared(comparison) ? comparison : undefined;
  }

  protected readAgainst(advisorySet: number): string {
    return $localize`advisory set ${advisorySet}:advisorySet:, which the findings were read against`;
  }
}
