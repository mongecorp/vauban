import { booleanAttribute, ChangeDetectionStrategy, Component, input, output } from '@angular/core';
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
      class="flex flex-wrap items-start gap-3 border-b px-6 py-4 text-sm lg:px-10"
      [class]="
        isDegraded()
          ? 'border-undetermined-border bg-undetermined-surface border-dashed'
          : 'bg-muted'
      "
    >
      <ng-content select="[bannerSign]" />
      <div class="flex min-w-60 flex-1 flex-col gap-1">
        <p [id]="titleId" class="font-semibold" [class.text-undetermined]="isDegraded()">
          {{ title() }}
        </p>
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
  public readonly isDegraded = input(false, { alias: 'degraded', transform: booleanAttribute });
  public readonly putOff = output();

  protected readonly titleId = `banner-${++banners}`;
}
