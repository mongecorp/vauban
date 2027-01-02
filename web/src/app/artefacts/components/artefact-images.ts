import { DecimalPipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, inject, input, LOCALE_ID } from '@angular/core';
import { RouterLink } from '@angular/router';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideDownload } from '@ng-icons/lucide';
import { signCheck, signDash } from '@shared/signs';
import { shortDigest } from '../listed-image';
import { withoutHttps } from '@shared/upstream';

type IndexedImageView = components['schemas']['IndexedImageView'];
type LackingView = components['schemas']['LackingView'];

/** Each image a multi-arch image lists, and where it is held, on one row each. */
@Component({
  selector: 'vb-artefact-images',
  imports: [DecimalPipe, NgIcon, RouterLink],
  providers: [provideIcons({ lucideDownload, signCheck, signDash })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section aria-labelledby="images" class="flex flex-col gap-2">
      <h2 id="images" class="section-title" i18n>
        {count(), plural, =1 {Lists 1 image} other {Lists {{ count() | number }} images}}
      </h2>
      @if (images().length < count()) {
        <p class="text-muted-foreground text-sm" i18n>
          {images().length, plural,
            =1 {Only the first is shown.}
            other {Only the first {{ images().length | number }} are shown.}
          }
        </p>
      }
      @if (images().length > 0) {
        <ul class="flex flex-col ruled item-list divide-y border-b">
          @for (image of images(); track $index) {
            <li class="flex flex-col gap-1 text-sm">
              <div class="flex flex-wrap items-center gap-2">
                @if (image.platform; as platform) {
                  <span class="font-medium">{{ platform }}</span>
                } @else {
                  <span class="font-medium" i18n>No platform</span>
                }
                @if (image.links.self) {
                  <a
                    class="font-mono text-xs underline underline-offset-4"
                    [routerLink]="['/artefacts', image.digest]"
                    [title]="image.digest"
                    >{{ shortDigest(image) }}</a
                  >
                } @else {
                  <span class="font-mono text-xs" [title]="image.digest">{{
                    shortDigest(image)
                  }}</span>
                }
              </div>
              @if (image.heldIn.length > 0) {
                <p class="flex items-center gap-1">
                  <ng-icon name="signCheck" aria-hidden="true" />
                  {{ heldIn(image.heldIn) }}
                </p>
              }
              @for (lacking of image.notHeldIn; track lacking.repository) {
                <p class="text-muted-foreground flex items-center gap-1">
                  @if (lacking.isDownloadedWhenPulled) {
                    <ng-icon name="lucideDownload" aria-hidden="true" />
                    {{ notHeldYet(lacking) }}
                  } @else {
                    <ng-icon name="signDash" aria-hidden="true" />
                    <ng-container i18n>Not held locally in {{ lacking.repository }}</ng-container>
                  }
                </p>
              }
            </li>
          }
        </ul>
      }
    </section>
  `,
})
export class ArtefactImages {
  public readonly images = input.required<readonly IndexedImageView[]>();
  /** How many it lists, shown or not. */
  public readonly count = input.required<number>();

  protected readonly shortDigest = shortDigest;
  private readonly joined = new Intl.ListFormat(inject(LOCALE_ID));

  protected heldIn(repositories: string[]): string {
    const all = this.joined.format(repositories);
    return $localize`Held locally in ${all}:repositories:`;
  }

  /** A remote's name often reads as its upstream's, so both are said. */
  protected notHeldYet({ repository, upstream }: LackingView): string {
    return upstream
      ? $localize`Not held locally in ${repository}:repository: yet: it is downloaded from ${withoutHttps(upstream)}:upstream: when it is first pulled`
      : $localize`Not held locally in ${repository}:repository: yet: it is downloaded when it is first pulled`;
  }
}
