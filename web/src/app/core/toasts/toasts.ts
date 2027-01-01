import { Clipboard } from '@angular/cdk/clipboard';
import { afterNextRender, DOCUMENT, inject, Injectable, Injector } from '@angular/core';
import { components } from '@contract';
import { Change } from '@core/fresh-proof/fresh-proof';
import { toast } from '@spartan-ng/brain/sonner';

type Problem = components['schemas']['Problem'];

const DONE_MS = 6_000;

/** What is said of a change, done or refused. */
export interface Outcome {
  readonly done: string;
  readonly refused: string;
}

/** Says what came of a change over the page, wherever it is scrolled to. */
@Injectable({ providedIn: 'root' })
export class Toasts {
  private readonly clipboard = inject(Clipboard);
  private readonly document = inject(DOCUMENT);
  private readonly injector = inject(Injector);
  private cameFrom: EventTarget | null = null;

  /** Says what came of `change`, once `moveFocus` has left what a change that is done takes away. */
  settle(change: Change<unknown> | undefined, outcome: Outcome, moveFocus?: () => void): void {
    if (!change || 'isCancelled' in change) {
      return;
    }
    if ('problem' in change) {
      this.refuse(outcome.refused, change.problem);
      return;
    }
    this.done(outcome.done, moveFocus, outcome.refused);
  }

  /** Says `said` after `moveFocus`, in the place of the refusal `replaced` if it is on screen. */
  done(said: string, moveFocus?: () => void, replaced = said): void {
    this.afterRender(() => {
      moveFocus?.();
      toast.success(said, {
        id: replaced,
        duration: DONE_MS,
        important: false,
        description: undefined,
        action: undefined,
        onDismiss: this.givesFocusBack,
      });
    });
  }

  /** Says `said` and why, until it is closed. */
  refuse(said: string, problem: Problem): void {
    this.afterRender(() =>
      toast.error(said, {
        id: said,
        duration: Infinity,
        important: true,
        description: problem.detail,
        action: problem.type === 'about:blank' ? undefined : this.copying(problem.type),
        onDismiss: this.givesFocusBack,
      }),
    );
  }

  /** Keeps where focus comes from as it enters the toasts, to give it back once the one holding it is closed. */
  entered({ target, relatedTarget }: FocusEvent): void {
    if (!isInToast(relatedTarget) && isInToast(target)) {
      this.cameFrom = relatedTarget;
    }
  }

  private readonly givesFocusBack = (): void => {
    if (isInToast(this.document.activeElement) && this.cameFrom instanceof HTMLElement) {
      this.cameFrom.focus({ preventScroll: true });
    }
  };

  private copying(code: string) {
    return {
      label: $localize`:@@toast.copy-error-code:Copy error code`,
      onClick: (pressed: MouseEvent) => {
        pressed.preventDefault();
        this.clipboard.copy(code);
      },
    };
  }

  private afterRender(say: () => void): void {
    afterNextRender(say, { injector: this.injector });
  }
}

function isInToast(target: EventTarget | null): boolean {
  return target instanceof Element && target.closest('[data-sonner-toaster]') !== null;
}
