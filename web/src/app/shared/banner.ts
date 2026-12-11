import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { HlmButtonImports } from '@spartan-ng/helm/button';

let banners = 0;

/** A banner over the page: its sign, a title and what to know, then its actions and Not now. */
@Component({
  selector: 'vb-banner',
  imports: [HlmButtonImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'block' },
  template: `
    <section
      [attr.aria-labelledby]="titleId"
      class="bg-muted m-6 mb-0 flex flex-wrap items-start gap-3 rounded-md border p-4 text-sm"
    >
      <ng-content select="[bannerSign]" />
      <div class="flex min-w-60 flex-1 flex-col gap-1">
        <p [id]="titleId" class="font-medium">{{ title() }}</p>
        <ng-content />
      </div>
      <div class="flex gap-2">
        <ng-content select="[bannerAction]" />
        <button hlmBtn variant="ghost" size="sm" type="button" (click)="putOff.emit()" i18n>
          Not now
        </button>
      </div>
    </section>
  `,
})
export class Banner {
  public readonly title = input.required<string>();
  public readonly putOff = output();

  protected readonly titleId = `banner-${++banners}`;
}
