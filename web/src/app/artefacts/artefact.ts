import { ChangeDetectionStrategy, Component, effect, inject, input } from '@angular/core';
import { Refusal } from '@shared/refusal';
import { ArtefactPage } from './artefact-page';

/** Artefact: one digest, where it is held, and how it stands. */
@Component({
  selector: 'vb-artefact',
  imports: [Refusal],
  providers: [ArtefactPage],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold">Artefact</h1>
        <p class="text-muted-foreground font-mono text-sm break-all">{{ digest() }}</p>
      </header>
      @if (page.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (page.artefact(); as artefact) {
        <p class="text-muted-foreground text-sm">{{ artefact.mediaType }}</p>
        <section aria-labelledby="held-in" class="flex flex-col gap-2">
          <h2 id="held-in" class="text-lg font-semibold">Held in</h2>
          <ul aria-label="Held in" class="flex flex-col divide-y rounded-md border">
            @for (placement of artefact.placements; track placement.repository) {
              <li class="flex flex-wrap items-center gap-2 p-3 text-sm">
                <span class="font-medium">{{ placement.repository }}</span>
                @for (tag of placement.tags; track tag) {
                  <span class="rounded border px-1.5 font-mono text-xs">{{ tag }}</span>
                }
                @if (placement.isReleased) {
                  <span class="rounded border px-1.5 text-xs">Released</span>
                }
                <span class="text-muted-foreground ml-auto font-mono text-xs">
                  {{ moment(placement.pushedAt) }}
                </span>
              </li>
            }
          </ul>
        </section>
      }
    </section>
  `,
})
export class Artefact {
  protected readonly page = inject(ArtefactPage);

  public readonly digest = input.required<string>();

  constructor() {
    effect(() => void this.page.load(this.digest()));
  }

  protected moment(pushedAt: string): string {
    return `${pushedAt.slice(0, 16).replace('T', ' ')} UTC`;
  }
}
