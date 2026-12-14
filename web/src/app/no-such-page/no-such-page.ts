import { Location } from '@angular/common';
import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Session } from '@core/session/session';

/** An address nothing answers: says so, keeps it in view, and offers a way on. */
@Component({
  selector: 'vb-no-such-page',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section
      class="flex flex-col gap-3"
      [class]="isSignedIn ? 'max-w-xl p-6' : 'items-center text-center'"
    >
      <h1 class="text-2xl" [class]="isSignedIn ? 'font-semibold' : 'font-bold'" i18n>
        No such page
      </h1>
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
    </section>
  `,
})
export class NoSuchPage {
  protected readonly address = inject(Location).path();
  protected readonly isSignedIn = inject(Session).isAuthenticated();
}
