import { expect } from 'vitest';

/** Expects a button to say it is busy, and still to hold the focus. */
export function expectFocusedAndBusy(button: HTMLButtonElement): void {
  expect(button.disabled).toBe(false);
  expect(button.getAttribute('aria-disabled')).toBe('true');
  expect(button.getAttribute('aria-busy')).toBe('true');
  expect(document.activeElement).toBe(button);
}

/** Expects a button to say it waits for its answer, and presses it again, which must send nothing. */
export function pressWhileBusy(button: HTMLButtonElement | undefined): void {
  expect(button?.getAttribute('aria-busy')).toBe('true');
  button!.click();
}
