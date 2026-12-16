import { DOCUMENT, Directive, inject, input } from '@angular/core';
import { CanDeactivateFn } from '@angular/router';

/** A page that may show a secret once, and the question leaving asks while it is on screen. */
export interface ShowsASecret {
  readonly leavingQuestion: () => string | undefined;
}

/** Asks before leaving a page while the secret it shows once is still on screen. */
export const asksBeforeLosingASecret: CanDeactivateFn<ShowsASecret> = (page) => {
  const asked = page.leavingQuestion();
  if (!asked) {
    return true;
  }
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
