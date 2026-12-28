import { DecimalPipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { components } from '@contract';
import { TableImports } from '@shared/table';
import { HlmButtonImports } from '@spartan-ng/helm/button';

type ArtefactCompositionView = components['schemas']['ArtefactCompositionView'];
type ComponentView = components['schemas']['ComponentView'];

/** What the artefact is made of. */
@Component({
  selector: 'vb-artefact-composition',
  imports: [DecimalPipe, HlmButtonImports, TableImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let view = composition();
    @let total = view.components.length;
    @let count = shown().length;
    @if (count < total) {
      <p class="flex flex-wrap items-center gap-2 text-sm">
        <span i18n
          >Showing {count, plural, =1 {1 component} other {{{ count | number }} components}} with
          findings of {{ total | number }}</span
        >
        <button hlmBtn variant="ghost" size="sm" type="button" (click)="showAll.emit()" i18n>
          Show all {{ total | number }}
        </button>
      </p>
    }
    @if (count > 0) {
      <table vbTable>
        <caption class="sr-only" i18n>
          The components it is made of
        </caption>
        <thead vbTableHead>
          <tr>
            <th vbHeaderCell scope="col" i18n>Component</th>
            <th vbHeaderCell scope="col" i18n>Package URL</th>
            <th vbHeaderCell scope="col" class="w-32" i18n>Licence</th>
          </tr>
        </thead>
        <tbody vbTableBody>
          @for (component of shown(); track component.purl + component.path) {
            <tr>
              <td vbCell>{{ component.name }} {{ component.version }}</td>
              <td vbCell class="font-mono text-xs break-all">{{ component.purl }}</td>
              <td vbCell>{{ component.licence ?? '—' }}</td>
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
  public readonly shown = input.required<readonly ComponentView[]>();
  public readonly showAll = output();
}
