import { afterNextRender, DOCUMENT, inject, Injectable, Injector } from '@angular/core';
import { NavigationEnd, Router } from '@angular/router';
import { filter } from 'rxjs';

/** Moves focus to the heading of each page navigation opens, but not one opened in its place. */
@Injectable({ providedIn: 'root' })
export class PageFocus {
  private readonly router = inject(Router);
  private readonly document = inject(DOCUMENT);
  private readonly injector = inject(Injector);

  start(): void {
    let shown: string | undefined;
    this.router.events
      .pipe(filter((event) => event instanceof NavigationEnd))
      .subscribe((event) => {
        const page = event.urlAfterRedirects.split(/[?#]/)[0];
        const isAnotherPage = shown !== undefined && page !== shown;
        const navigation = this.router.getCurrentNavigation();
        const isInPlace =
          navigation?.trigger === 'imperative' && navigation.extras.replaceUrl === true;
        shown = page;
        if (isAnotherPage && !isInPlace) {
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
