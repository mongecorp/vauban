import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { components } from '@contract';
import { severitySaid } from '@shared/severity';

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
            </div>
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
  public readonly findings = input.required<FindingView[]>();
  /** The advisory set the findings are read under, when the frame names it. */
  public readonly asOf = input<number>();

  protected readonly severitySaid = severitySaid;

  protected readAgainst(advisorySet: number): string {
    return $localize`advisory set ${advisorySet}:advisorySet:, which the findings were read against`;
  }
}
