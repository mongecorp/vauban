import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { components } from '@contract';

type RepositoryWaiversView = components['schemas']['RepositoryWaiversView'];

/** Each waiver that covers the artefact, in the repository that granted it. */
@Component({
  selector: 'vb-artefact-waivers',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (granted().length > 0) {
      <ul class="flex flex-col divide-y rounded-md border">
        @for (repository of repositories(); track repository.repository) {
          @for (waiver of repository.waivers; track waiver.id) {
            <li class="flex flex-col gap-1 p-3 text-sm">
              <div class="flex flex-wrap items-center gap-2">
                <span class="font-medium">{{ repository.repository }}</span>
                <span>{{ waiver.advisory }}</span>
              </div>
              <p>{{ waiver.justification }}</p>
              <p class="text-muted-foreground text-xs" i18n>
                until {{ waiver.expiresAt.slice(0, 10) }}
              </p>
            </li>
          }
        }
      </ul>
    } @else {
      <p class="text-sm" i18n>No waiver covers it.</p>
    }
  `,
})
export class ArtefactWaivers {
  public readonly repositories = input.required<RepositoryWaiversView[]>();

  protected granted() {
    return this.repositories().flatMap((repository) => repository.waivers);
  }
}
