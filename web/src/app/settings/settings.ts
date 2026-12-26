import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Refusal } from '@shared/refusal';
import { SettingsAreas } from './settings-areas';
import { Page } from '@shared/page';

/** Settings: the areas this install offers to set. */
@Component({
  selector: 'vb-settings',
  imports: [Page, Refusal, RouterLink],
  providers: [SettingsAreas],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage reading class="gap-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Settings</h1>
        <p class="text-muted-foreground text-sm" i18n>How this install is set up.</p>
      </header>
      @if (settings.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      } @else {
        <ul class="divide-y rounded-lg border">
          @for (area of settings.areas(); track area.path) {
            <li class="flex flex-col gap-1 p-3">
              <a class="font-medium underline-offset-4 hover:underline" [routerLink]="area.path">{{
                area.name
              }}</a>
              <p class="text-muted-foreground text-sm">{{ area.purpose }}</p>
            </li>
          } @empty {
            <li class="text-muted-foreground p-3 text-sm" i18n>
              There is nothing here for you to set.
            </li>
          }
        </ul>
      }
    </section>
  `,
})
export class Settings {
  protected readonly settings = inject(SettingsAreas);
}
