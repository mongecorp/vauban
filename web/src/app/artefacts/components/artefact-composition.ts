import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { components } from '@contract';

type ArtefactCompositionView = components['schemas']['ArtefactCompositionView'];

/** What the artefact is made of. */
@Component({
  selector: 'vb-artefact-composition',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let view = composition();
    @if (view.components.length > 0) {
      <table class="w-full table-fixed text-left text-sm">
        <caption class="sr-only" i18n>
          The components it is made of
        </caption>
        <thead class="text-muted-foreground border-b text-xs uppercase">
          <tr>
            <th scope="col" class="p-2 font-semibold" i18n>Component</th>
            <th scope="col" class="p-2 font-semibold" i18n>Package URL</th>
            <th scope="col" class="w-32 p-2 font-semibold" i18n>Licence</th>
          </tr>
        </thead>
        <tbody class="divide-y">
          @for (component of view.components; track component.purl + component.path) {
            <tr class="align-top">
              <td class="p-2">{{ component.name }} {{ component.version }}</td>
              <td class="p-2 font-mono text-xs break-all">{{ component.purl }}</td>
              <td class="p-2">{{ component.licence ?? '—' }}</td>
            </tr>
          }
        </tbody>
      </table>
    } @else if (view.quality === 'complete') {
      <p class="text-sm" i18n>It contains no packages.</p>
    }
  `,
})
export class ArtefactComposition {
  public readonly composition = input.required<ArtefactCompositionView>();
}
