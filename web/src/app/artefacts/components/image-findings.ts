import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { components } from '@contract';
import { shortDigest } from '../listed-image';
import { ArtefactFindings } from './artefact-findings';

type ImageFindingsView = components['schemas']['ImageFindingsView'];

/** What is found in each image of a multi-arch image that is held, and how many are not. */
@Component({
  selector: 'vb-image-findings',
  imports: [ArtefactFindings, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-col gap-4">
      @if (notHeld(); as count) {
        <p class="text-sm" i18n>
          {count, plural,
            =1 {1 of the images it lists is not held locally, so its findings are not known.}
            other {
              {{ count }} of the images it lists are not held locally, so their findings are not
              known.
            }
          }
        </p>
      }
      @for (image of held(); track $index) {
        <section [attr.aria-labelledby]="'findings-' + $index" class="flex flex-col gap-1">
          <h2 [id]="'findings-' + $index" class="text-sm font-semibold">
            <a
              class="underline underline-offset-4"
              [routerLink]="['/artefacts', image.digest]"
              [title]="image.digest"
              >{{ image.platform ?? shortDigest(image) }}</a
            >
          </h2>
          @if (image.comparison || image.findings.length > 0) {
            <vb-artefact-findings
              [findings]="image.findings"
              [comparison]="image.comparison ?? undefined"
              [asOf]="asOf()"
            />
          } @else {
            <p class="text-sm" i18n>
              No component is recorded of this image, so its findings are not known.
            </p>
          }
        </section>
      }
    </div>
  `,
})
export class ImageFindings {
  public readonly images = input.required<readonly ImageFindingsView[]>();
  /** The advisory set the findings are read under, when the frame names it. */
  public readonly asOf = input<number>();

  protected readonly shortDigest = shortDigest;
  protected readonly held = computed(() => this.images().filter((image) => image.isHeld));
  protected readonly notHeld = computed(() => this.images().length - this.held().length);
}
