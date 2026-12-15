import { Clipboard } from '@angular/cdk/clipboard';
import { ChangeDetectionStrategy, Component, inject, input } from '@angular/core';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideCircleX } from '@ng-icons/lucide';
import { HlmButtonImports } from '@spartan-ng/helm/button';

type Problem = components['schemas']['Problem'];

/** A refused change, in place: the server's detail, and its problem type as a code to copy. */
@Component({
  selector: 'vb-refusal',
  imports: [HlmButtonImports, NgIcon],
  providers: [provideIcons({ lucideCircleX })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div role="alert" class="text-destructive flex flex-col gap-1 text-sm">
      <p class="flex items-center gap-2">
        <ng-icon name="lucideCircleX" aria-hidden="true" />
        {{ problem().detail }}
      </p>
      @if (problem().type !== 'about:blank') {
        <p class="flex flex-wrap items-center gap-2">
          <code class="font-mono text-xs">{{ problem().type }}</code>
          <button
            hlmBtn
            variant="link"
            size="sm"
            type="button"
            class="text-destructive"
            (click)="copy()"
            i18n
          >
            Copy error code
          </button>
        </p>
      }
    </div>
  `,
})
export class Refusal {
  private readonly clipboard = inject(Clipboard);

  public readonly problem = input.required<Problem>();

  protected copy() {
    this.clipboard.copy(this.problem().type);
  }
}
