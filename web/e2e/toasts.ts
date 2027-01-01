import { Locator, Page } from '@playwright/test';

const TOASTER = '[aria-label^="Notifications"]';

/** What the page says of the changes just asked for, over whatever it is scrolled to. */
export function toasts(page: Page): Locator {
  return page.locator(TOASTER).getByRole('listitem');
}

/** Notes from now on where the focus is once a toast says something. */
export function watchFocusWhenToasted(page: Page): Promise<void> {
  return page.evaluate((toaster) => {
    const seen = window as unknown as { focusedWhenToasted?: string };
    new MutationObserver((_, observer) => {
      seen.focusedWhenToasted = document.activeElement?.textContent?.trim();
      observer.disconnect();
    }).observe(document.querySelector(toaster)!, { childList: true, subtree: true });
  }, TOASTER);
}

export function focusedWhenToasted(page: Page): Promise<string | undefined> {
  return page.evaluate(
    () => (window as unknown as { focusedWhenToasted?: string }).focusedWhenToasted,
  );
}
