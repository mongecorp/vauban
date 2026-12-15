import { DOCUMENT, Directive, inject, input } from '@angular/core';
import { CanDeactivateFn } from '@angular/router';

/** A page that may show a secret once: what leaving it would lose, while it is on screen. */
export interface ShowsASecret {
  readonly shownSecret: () => string | undefined;
}

/** Asks before leaving a page while the secret it shows once is still on screen. */
export const asksBeforeLosingASecret: CanDeactivateFn<ShowsASecret> = (page) => {
  const shown = page.shownSecret();
  if (!shown) {
    return true;
  }
  const lost = shown.charAt(0).toUpperCase() + shown.slice(1);
  const asked = $localize`Leave? ${lost}:secret: is shown only here, and leaving loses it.`;
  return inject(DOCUMENT).defaultView?.confirm(asked) ?? true;
};

/** Asks the browser to confirm closing or reloading the tab while a secret is on screen. */
@Directive({
  selector: '[vbKeepsSecret]',
  host: { '(window:beforeunload)': 'warn($event)' },
})
export class KeepsSecret {
  /** What closing the tab would lose, or nothing once no secret is on screen. */
  public readonly vbKeepsSecret = input<string | undefined>();

  protected warn(event: BeforeUnloadEvent): void {
    if (this.vbKeepsSecret()) {
      event.preventDefault();
    }
  }
}
