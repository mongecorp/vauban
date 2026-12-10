import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { Router } from '@angular/router';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmInputImports } from '@spartan-ng/helm/input';

/** Find affected: the question, asked by an advisory id. */
@Component({
  selector: 'vb-find-affected',
  imports: [HlmButtonImports, HlmInputImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex max-w-2xl flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Find affected</h1>
        <p class="text-muted-foreground" i18n>
          What is affected? Ask by a CVE, a GHSA or a feed's id.
        </p>
      </header>
      <form class="flex gap-2" (submit)="find($event)">
        <label class="sr-only" for="affected-id" i18n>Advisory id</label>
        <input
          hlmInput
          id="affected-id"
          class="flex-1"
          placeholder="CVE-2026-1234"
          i18n-placeholder
          [value]="id()"
          (input)="id.set($any($event.target).value)"
        />
        <button hlmBtn type="submit" i18n>Find</button>
      </form>
    </section>
  `,
})
export class FindAffected {
  private readonly router = inject(Router);

  protected readonly id = signal('');

  protected find(event: Event): void {
    event.preventDefault();
    const id = this.id().trim();
    if (id) {
      void this.router.navigate(['/supply/affected', id]);
    }
  }
}
