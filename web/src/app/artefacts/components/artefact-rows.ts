import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  inject,
  input,
  LOCALE_ID,
} from '@angular/core';
import { NgTemplateOutlet } from '@angular/common';
import { RouterLink } from '@angular/router';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideLayers } from '@ng-icons/lucide';
import {
  signAttached,
  signAttention,
  signCheck,
  signCross,
  signDash,
  signPending,
  signQuestion,
} from '@shared/signs';
import { TableImports } from '@shared/table';
import { kindSaid, packageVersion } from '@shared/named';
import { verdictChip, verdictSaid } from '../verdicts';

type ListedArtefactView = components['schemas']['ListedArtefactView'];
type ReferredSubjectView = components['schemas']['ReferredSubjectView'];

/** The artefacts as spacious rows: where each is held, its tags, its digest, when and how judged. */
@Component({
  selector: 'vb-artefact-rows',
  imports: [NgIcon, NgTemplateOutlet, RouterLink, TableImports],
  providers: [
    provideIcons({
      lucideLayers,
      signAttached,
      signAttention,
      signCheck,
      signCross,
      signDash,
      signPending,
      signQuestion,
    }),
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <table vbTable>
      <caption class="sr-only" i18n>
        The artefacts you may read, newest push first
      </caption>
      <thead vbTableHead>
        <tr>
          <th vbHeaderCell scope="col" i18n>Artefact</th>
          <th vbHeaderCell scope="col" class="hidden w-44 sm:table-cell" i18n>Pushed</th>
          <th vbHeaderCell scope="col" class="hidden w-40 sm:table-cell" i18n>Verdict</th>
        </tr>
      </thead>
      <tbody vbTableBody>
        @for (artefact of artefacts(); track artefact.repository + artefact.digest) {
          <tr class="align-top">
            <td vbCell>
              <div class="flex flex-col gap-1">
                <div class="flex flex-wrap items-center gap-2">
                  <a
                    class="font-semibold wrap-anywhere underline-offset-4 hover:underline"
                    [routerLink]="'/supply/artefacts/' + artefact.digest"
                    [attr.aria-label]="linkName(artefact)"
                    (keydown.arrowdown)="step($event, 1)"
                    (keydown.arrowup)="step($event, -1)"
                    >{{ shown(artefact) }}</a
                  >
                  @for (tag of artefact.tags; track tag) {
                    <span class="bg-secondary rounded px-1.5 font-mono text-xs wrap-anywhere">{{
                      tag
                    }}</span>
                  }
                  @if (artefact.isReleased) {
                    <span class="rounded border px-1.5 text-xs" i18n>Released</span>
                  }
                </div>
                <div class="text-muted-foreground font-mono text-xs" [title]="artefact.digest">
                  {{ short(artefact.digest) }} ·
                  {{ kindSaid(artefact.mediaType, artefact.ecosystem) }}
                  @if (artefact.package) {
                    · <ng-container i18n>in {{ artefact.repository }}</ng-container>
                  }
                </div>
                @if (artefact.referred; as referred) {
                  <!-- prettier-ignore -->
                  <p class="text-muted-foreground text-xs wrap-anywhere" i18n>Refers to @if (referred.subject.links) {<a class="underline underline-offset-4" [routerLink]="['/supply/artefacts', referred.subject.digest]">{{ subject(artefact.repository, referred.subject) }}</a>} @else {<span>{{ subject(artefact.repository, referred.subject) }}</span>}@if (referred.artifactType; as artifactType) {, as <code>{{ artifactType }}</code>}</p>
                }
                <div class="flex flex-col gap-1 sm:hidden">
                  <span class="font-mono text-xs" i18n>Pushed {{ moment(artefact.pushedAt) }}</span>
                  <ng-container *ngTemplateOutlet="verdictOf; context: { $implicit: artefact }" />
                </div>
              </div>
            </td>
            <td vbCell class="hidden font-mono text-xs sm:table-cell">
              {{ moment(artefact.pushedAt) }}
            </td>
            <td vbCell class="hidden sm:table-cell">
              <ng-container *ngTemplateOutlet="verdictOf; context: { $implicit: artefact }" />
            </td>
          </tr>
        }
      </tbody>
    </table>
    <ng-template #verdictOf let-artefact>
      <div
        class="inline-flex items-start gap-1 rounded-md border px-2 py-0.5 text-xs font-semibold"
        [class]="chip(artefact)"
      >
        <ng-icon [name]="verdict(artefact).icon" class="mt-0.5 shrink-0" aria-hidden="true" />
        <span>{{ verdict(artefact).said }}</span>
      </div>
      @if (artefact.uncompared; as uncompared) {
        <!-- prettier-ignore -->
        <p class="text-muted-foreground pl-5 text-xs" i18n="@@artefacts.notCompared">{uncompared, plural, =1 {1 not compared} other {{{ uncompared }} not compared}}</p>
      }
    </ng-template>
  `,
})
export class ArtefactRows {
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly locale = inject(LOCALE_ID);

  protected readonly kindSaid = kindSaid;

  public readonly artefacts = input.required<ListedArtefactView[]>();

  /** Moves the focus to the artefact `by` rows away, staying on the first or the last. */
  protected step(event: Event, by: number) {
    event.preventDefault();
    const links = Array.from(
      this.host.nativeElement.querySelectorAll<HTMLElement>('tbody tr'),
      (row) => row.querySelector<HTMLElement>('a'),
    );
    const next = links[links.indexOf(event.target as HTMLElement) + by];
    next?.focus();
  }

  /** The words the link shows: the package and version, or the repository holding the image. */
  protected shown(artefact: ListedArtefactView): string {
    return artefact.package
      ? packageVersion(artefact.package, artefact.mediaType)
      : artefact.repository;
  }

  /** What the link opens, beginning with the words it shows. */
  protected linkName(artefact: ListedArtefactView): string {
    const shown = this.shown(artefact);
    const digest = this.short(artefact.digest);
    if (artefact.tags.length === 0) {
      return $localize`${shown}:artefact:, ${digest}:digest:`;
    }
    const tags = new Intl.ListFormat(this.locale, { type: 'conjunction' }).format(artefact.tags);
    return $localize`${shown}:artefact:, tagged ${tags}:tags:, ${digest}:digest:`;
  }

  /** A referrer's subject, held in its repository: by its first tag, or by its digest. */
  protected subject(repository: string, { digest, tags }: ReferredSubjectView): string {
    const [tag] = tags;
    return tag ? `${repository}:${tag}` : `${repository}, ${this.short(digest)}`;
  }

  protected short(digest: string): string {
    return digest.slice(0, 'sha256:'.length + 12);
  }

  protected moment(pushedAt: string): string {
    return $localize`${pushedAt.slice(0, 16).replace('T', ' ')}:moment: UTC`;
  }

  protected verdict(artefact: ListedArtefactView) {
    return verdictSaid(artefact.verdict);
  }

  protected chip(artefact: ListedArtefactView): string {
    return verdictChip(artefact.verdict);
  }
}
