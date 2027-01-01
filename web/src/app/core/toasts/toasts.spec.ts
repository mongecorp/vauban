import { Clipboard } from '@angular/cdk/clipboard';
import { TestBed } from '@angular/core/testing';
import { toastState } from '@spartan-ng/brain/sonner';
import { Toasts } from './toasts';
import { dismissToasts, toasted } from './toasts.testing';

const REVOCATION = { done: 'Revoked nightly.', refused: 'Could not revoke the token nightly.' };
const ALREADY_REVOKED = {
  type: 'urn:vauban:problem:no-such-token',
  detail: 'The token is already revoked.',
  status: 404,
};

describe('Toasts', () => {
  beforeEach(() => dismissToasts());

  function settled(change: Parameters<Toasts['settle']>[0], moveFocus?: () => void) {
    TestBed.inject(Toasts).settle(change, REVOCATION, moveFocus);
    TestBed.tick();
  }

  it('says a change that is done, and lets it leave by itself', () => {
    settled({ answer: null });

    expect(toasted()).toEqual(['success: Revoked nightly.']);
    expect(toastState.toasts()[0].duration).toBeLessThan(Infinity);
  });

  it('says a refused change with the server’s words, until it is closed', () => {
    settled({ problem: ALREADY_REVOKED });

    expect(toasted()).toEqual([
      'error: Could not revoke the token nightly. The token is already revoked.',
    ]);
    expect(toastState.toasts()[0].duration).toBe(Infinity);
  });

  it('interrupts a screen reader for a refusal only', () => {
    settled({ answer: null });
    expect(toastState.toasts()[0].important).toBe(false);

    settled({ problem: ALREADY_REVOKED });
    expect(toastState.toasts()[0].important).toBe(true);
  });

  it('says nothing of a change given up before it was made', () => {
    settled({ isCancelled: true });

    expect(toasted()).toEqual([]);
  });

  it('moves focus before it says the change, and leaves it where it is on a refusal', () => {
    const saidWhenFocused: string[][] = [];

    settled({ problem: ALREADY_REVOKED }, () => saidWhenFocused.push(toasted()));
    dismissToasts();
    settled({ answer: null }, () => saidWhenFocused.push(toasted()));

    expect(saidWhenFocused).toEqual([[]]);
  });

  it('takes the place of the refusal once the same change is done', () => {
    settled({ problem: ALREADY_REVOKED });
    settled({ answer: null });

    expect(toasted()).toEqual(['success: Revoked nightly.']);
    expect(toastState.toasts()[0].duration).toBeLessThan(Infinity);
    expect(toastState.toasts()[0].action).toBeUndefined();
  });

  it('copies the error code of a refusal, and keeps the refusal on screen', () => {
    const copy = vi.spyOn(TestBed.inject(Clipboard), 'copy').mockReturnValue(true);
    settled({ problem: ALREADY_REVOKED });

    const pressed = new MouseEvent('click', { cancelable: true });
    toastState.toasts()[0].action?.onClick(pressed);

    expect(copy).toHaveBeenCalledWith('urn:vauban:problem:no-such-token');
    expect(pressed.defaultPrevented).toBe(true);
  });

  it('offers no error code to copy where the refusal has none', () => {
    settled({ problem: { ...ALREADY_REVOKED, type: 'about:blank' } });

    expect(toastState.toasts()[0].action).toBeUndefined();
  });
});
