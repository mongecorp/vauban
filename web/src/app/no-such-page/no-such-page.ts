import { Location } from '@angular/common';
import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Session } from '@core/session/session';
import { Drawing } from '@shared/drawing';

/** An address nothing answers: says so, keeps it in view, and offers a way on. */
@Component({
  selector: 'vb-no-such-page',
  imports: [Drawing, RouterLink],
  host: { class: 'flex flex-1 flex-col' },
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section
      class="flex flex-1 flex-col gap-3"
      [class]="isSignedIn ? 'p-6 lg:px-10 lg:pt-8' : 'md:pt-10'"
    >
      <h1 class="page-title" i18n>No such page</h1>
      <p i18n>
        Nothing is at
        <code class="bg-muted rounded-sm px-1.5 font-mono text-sm break-all">{{ address }}</code>.
      </p>
      @if (isSignedIn) {
        <p class="text-sm" i18n>
          Check the address, or go to the overview:
          <a routerLink="/supply" class="underline underline-offset-4">Overview</a>
        </p>
      } @else {
        <p class="text-sm" i18n>
          Check the address, or go to sign in:
          <a routerLink="/login" class="underline underline-offset-4">Sign in</a>
        </p>
      }
      <vb-drawing name="stone404" class="mt-6 ml-auto w-full max-w-200 md:mt-auto" />
    </section>
  `,
})
export class NoSuchPage {
  protected readonly address = inject(Location).path();
  protected readonly isSignedIn = inject(Session).isAuthenticated();
}
