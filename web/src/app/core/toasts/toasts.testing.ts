import { toastState } from '@spartan-ng/brain/sonner';

/** What the toasts on screen say, the newest first, each after its type. */
export function toasted(): string[] {
  return toastState
    .toasts()
    .map(({ type, title, description }) =>
      [`${type}:`, title, description].filter(Boolean).join(' '),
    );
}

export function dismissToasts(): void {
  toastState.reset();
}
