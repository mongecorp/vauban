import { Directive } from '@angular/core';
import { classes } from '@spartan-ng/helm/utils';

/** A dialog that stays within the window: what it holds scrolls, and a long name wraps inside it. */
@Directive({ selector: 'hlm-dialog-content[vbFitsTheWindow]' })
export class FitsTheWindow {
  constructor() {
    classes(
      () =>
        'max-h-[calc(100dvh-1rem)] w-[calc(100vw-1rem)] max-w-[calc(100%-1rem)] gap-4 overflow-y-auto scroll-pb-24 p-4 wrap-anywhere sm:max-w-md sm:gap-6 sm:p-6',
    );
  }
}

/** A dialog's buttons, kept in view at its foot as what it holds scrolls above them. */
@Directive({ selector: 'hlm-dialog-footer[vbStaysInView]' })
export class StaysInView {
  constructor() {
    classes(
      () =>
        'bg-popover sticky -bottom-4 -mb-4 flex-row flex-wrap justify-end pb-4 sm:-bottom-6 sm:-mb-6 sm:pb-6 [&_button]:h-auto [&_button]:min-h-9 [&_button]:-scroll-mb-24 [&_button]:max-w-full [&_button]:whitespace-normal [&_button]:wrap-normal',
    );
  }
}
