import { ChangeDetectionStrategy, Component, signal } from '@angular/core';
import { RouterLink, RouterOutlet } from '@angular/router';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { Drawing, DrawingName } from '@shared/drawing';
import { vaubanMark } from '@shared/mark';

/** What a signed-out person meets: the product's name, a page, and the drawing its route names. */
@Component({
  selector: 'vb-login',
  imports: [Drawing, NgIcon, RouterLink, RouterOutlet],
  providers: [provideIcons({ vaubanMark })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <main
      class="grid min-h-svh"
      [class]="
        drawing() &&
        'grid-rows-[11.875rem_1fr] md:grid-rows-[18.75rem_1fr] lg:grid-cols-2 lg:grid-rows-1 max-md:[@media(height<43.75rem)]:grid-rows-1'
      "
    >
      <div class="flex flex-col gap-8 px-6 py-8 md:px-12 md:py-10">
        <a
          routerLink="/supply"
          class="flex w-fit items-center gap-3 text-2xl font-bold tracking-tight [font-stretch:88%]"
        >
          <ng-icon name="vaubanMark" class="text-3xl" aria-hidden="true" />
          <span i18n="the product's name, not translated">Vauban</span>
        </a>
        <div
          class="flex flex-1 flex-col"
          [class]="drawing() && 'mx-auto w-full max-w-[22.5rem] md:justify-center'"
        >
          <router-outlet
            #page="outlet"
            (activate)="drawing.set(page.activatedRouteData['drawing'])"
          />
        </div>
      </div>
      @if (drawing(); as drawing) {
        <div
          class="relative overflow-hidden max-lg:-order-1 max-lg:border-b lg:border-l max-md:[@media(height<43.75rem)]:hidden"
        >
          <vb-drawing
            [name]="drawing"
            class="absolute inset-x-0 max-lg:-top-[30vw] md:max-lg:-top-[26vw] lg:bottom-0"
          />
        </div>
      }
    </main>
  `,
})
export class AuthenticationPage {
  protected readonly drawing = signal<DrawingName | undefined>(undefined);
}
