import { afterNextRender, DOCUMENT, inject, Injectable, Injector } from '@angular/core';
import { NavigationEnd, Router } from '@angular/router';
import { filter } from 'rxjs';

/** Marks a navigation that opens a page in place of the one asked for, as a redirect does. */
export const IN_PLACE = 'in place of the page asked for';

/**
 * Moves focus to the heading of each page navigation opens; a page opened in place of another
 * keeps what was decided for the page it replaces.
 */
@Injectable({ providedIn: 'root' })
export class PageFocus {
  private readonly router = inject(Router);
  private readonly document = inject(DOCUMENT);
  private readonly injector = inject(Injector);

  start(): void {
    let shown: string | undefined;
    let isFocusMoved = false;
    this.router.events
      .pipe(filter((event) => event instanceof NavigationEnd))
      .subscribe((event) => {
        const page = event.urlAfterRedirects.split(/[?#]/)[0];
        const isAnotherPage = shown !== undefined && page !== shown;
        const isInPlace = this.router.getCurrentNavigation()?.extras.info === IN_PLACE;
        shown = page;
        if (!isInPlace) {
          isFocusMoved = isAnotherPage;
        }
        if (isAnotherPage && isFocusMoved) {
          afterNextRender(() => this.focusHeading(), { injector: this.injector });
        }
      });
  }

  private focusHeading(): void {
    const heading = this.document.querySelector<HTMLElement>('main h1, h1');
    if (!heading) {
      return;
    }
    heading.tabIndex = -1;
    heading.blur();
    heading.focus();
  }
}
