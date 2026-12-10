import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideCircleCheck, lucideCircleHelp, lucideCircleX, lucideClock } from '@ng-icons/lucide';

type ListedArtefactView = components['schemas']['ListedArtefactView'];

/** Each verdict in words, with an icon that repeats it, never colour alone. */
const VERDICTS: Readonly<Record<string, { said: string; icon: string }>> = {
  compliant: { said: 'Compliant', icon: 'lucideCircleCheck' },
  'non-compliant': { said: 'Non-compliant', icon: 'lucideCircleX' },
  unevaluable: { said: 'Not evaluated — served without a policy check', icon: 'lucideCircleHelp' },
  pending: { said: 'Pending', icon: 'lucideClock' },
};

/** The artefacts as spacious rows: where each is held, its tags, its digest, when and how judged. */
@Component({
  selector: 'vb-artefact-rows',
  imports: [NgIcon],
  providers: [provideIcons({ lucideCircleCheck, lucideCircleHelp, lucideCircleX, lucideClock })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <table class="w-full table-fixed text-left text-sm">
      <caption class="sr-only">
        The artefacts you may read, newest push first
      </caption>
      <thead class="text-muted-foreground border-b text-xs uppercase">
        <tr>
          <th scope="col" class="p-3 font-semibold">Artefact</th>
          <th scope="col" class="w-44 p-3 font-semibold">Pushed</th>
          <th scope="col" class="w-40 p-3 font-semibold">Verdict</th>
        </tr>
      </thead>
      <tbody class="divide-y">
        @for (artefact of artefacts(); track artefact.repository + artefact.digest) {
          <tr class="align-top">
            <td class="flex flex-col gap-1 p-3">
              <div class="flex flex-wrap items-center gap-2">
                <span class="font-medium">{{ artefact.repository }}</span>
                @for (tag of artefact.tags; track tag) {
                  <span class="rounded border px-1.5 font-mono text-xs">{{ tag }}</span>
                }
                @if (artefact.isReleased) {
                  <span class="rounded border px-1.5 text-xs">Released</span>
                }
              </div>
              <div class="text-muted-foreground font-mono text-xs" [title]="artefact.digest">
                {{ short(artefact.digest) }} · {{ artefact.ecosystem.toUpperCase() }}
              </div>
            </td>
            <td class="p-3 font-mono text-xs">{{ moment(artefact.pushedAt) }}</td>
            <td class="p-3">
              <div class="flex items-center gap-1">
                <ng-icon [name]="verdict(artefact).icon" aria-hidden="true" />
                {{ verdict(artefact).said }}
              </div>
            </td>
          </tr>
        }
      </tbody>
    </table>
  `,
})
export class ArtefactRows {
  public readonly artefacts = input.required<ListedArtefactView[]>();

  protected short(digest: string): string {
    return digest.slice(0, 'sha256:'.length + 12);
  }

  protected moment(pushedAt: string): string {
    return `${pushedAt.slice(0, 16).replace('T', ' ')} UTC`;
  }

  protected verdict(artefact: ListedArtefactView) {
    return VERDICTS[artefact.verdict] ?? { said: artefact.verdict, icon: 'lucideCircleHelp' };
  }
}
