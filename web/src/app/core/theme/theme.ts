import { DestroyRef, DOCUMENT, effect, inject, Injectable, signal } from '@angular/core';

@Injectable({ providedIn: 'root' })
export class Theme {
  private readonly document = inject(DOCUMENT);
  private readonly query = this.document.defaultView?.matchMedia('(prefers-color-scheme: dark)');

  readonly prefersDark = signal(this.query?.matches ?? false);

  constructor() {
    const onChange = (event: MediaQueryListEvent) => this.prefersDark.set(event.matches);
    this.query?.addEventListener('change', onChange);
    inject(DestroyRef).onDestroy(() => this.query?.removeEventListener('change', onChange));

    effect(() => {
      this.document.documentElement.classList.toggle('dark', this.prefersDark());
    });
  }
}
