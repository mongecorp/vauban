import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { components } from '@contract';
import { packageVersion } from '@shared/named';

type AffectedPlacementView = components['schemas']['AffectedPlacementView'];

/** What an artefact is known as wherever it is held: its repository, and its tags or version there. */
@Component({
  selector: 'vb-held-as',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @for (placement of placements(); track placement) {
      <span class="flex flex-wrap items-center gap-1">
        @if (placement.package; as held) {
          <span class="font-medium wrap-anywhere">{{
            packageVersion(held, placement.mediaType)
          }}</span>
          <span class="text-muted-foreground" i18n>in {{ placement.repository }}</span>
        } @else {
          <span class="font-medium wrap-anywhere">{{ placement.repository }}</span>
        }
        @for (tag of placement.tags; track tag) {
          <span class="bg-secondary rounded px-1.5 font-mono text-xs">{{ tag }}</span>
        }
      </span>
    }
  `,
  host: { class: 'flex flex-wrap items-center gap-x-3 gap-y-1' },
})
export class HeldAs {
  protected readonly packageVersion = packageVersion;

  public readonly placements = input.required<readonly AffectedPlacementView[]>();
}
