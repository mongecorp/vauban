import { Directive, ElementRef, inject, input, signal } from '@angular/core';

/** Says a button is busy while it sends, keeps its clicks, and leaves it the focus a disabled button loses. */
@Directive({
  selector: 'button[vbSending]',
  host: {
    class: `aria-disabled:opacity-50 aria-busy:[&>ng-icon]:hidden aria-busy:after:content-['']
      aria-busy:after:size-4 aria-busy:after:shrink-0 aria-busy:after:rounded-full
      aria-busy:after:border-2 aria-busy:after:border-current aria-busy:after:border-r-transparent
      motion-safe:aria-busy:after:animate-spin`,
    '[attr.aria-busy]': "vbSending() ? 'true' : null",
    '[attr.aria-disabled]': "vbSending() ? 'true' : null",
  },
})
export class Sending {
  public readonly vbSending = input.required<boolean>();

  constructor() {
    const button = inject<ElementRef<HTMLButtonElement>>(ElementRef).nativeElement;
    button.addEventListener('click', (click) => this.keepWhileBusy(click), { capture: true });
  }

  private keepWhileBusy(click: Event): void {
    if (this.vbSending()) {
      click.preventDefault();
      click.stopImmediatePropagation();
    }
  }
}

/** What a screen has sent and not had answered yet, by name, so that nothing is sent twice. */
export class InFlight {
  private readonly names = signal<ReadonlySet<string>>(new Set());

  has(name: string): boolean {
    return this.names().has(name);
  }

  /** Runs `send` as `name` until it settles; nothing when `name` is already on its way. */
  async once<T>(name: string, send: () => Promise<T>): Promise<T | undefined> {
    if (this.has(name)) {
      return undefined;
    }
    this.names.update((names) => new Set(names).add(name));
    try {
      return await send();
    } finally {
      this.names.update((names) => new Set([...names].filter((other) => other !== name)));
    }
  }
}
