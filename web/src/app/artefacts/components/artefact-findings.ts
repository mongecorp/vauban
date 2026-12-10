import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { components } from '@contract';
import { severitySaid } from '@shared/severity';

type FindingView = components['schemas']['FindingView'];

/** Each advisory that affects the artefact, where, and how to fix it. */
@Component({
  selector: 'vb-artefact-findings',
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
            <p>
              {{
                finding.fixedVersion
                  ? 'Fixed in ' + finding.fixedVersion
                  : 'No fixed version is known yet'
              }}
            </p>
          </li>
        }
      </ul>
    } @else {
      <p class="text-sm">No known advisory affects it.</p>
    }
  `,
})
export class ArtefactFindings {
  public readonly findings = input.required<FindingView[]>();

  protected readonly severitySaid = severitySaid;
}
