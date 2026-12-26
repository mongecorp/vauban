import { ChangeDetectionStrategy, Component, inject, input, linkedSignal } from '@angular/core';
import { Router } from '@angular/router';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmInputImports } from '@spartan-ng/helm/input';

/** The question Find affected answers: an advisory id, asked again from any answer. */
@Component({
  selector: 'vb-advisory-question',
  imports: [HlmButtonImports, HlmInputImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form class="flex gap-2" (submit)="find($event)">
      <label class="sr-only" for="affected-id" i18n>Advisory id</label>
      <input
        hlmInput
        id="affected-id"
        class="h-11 flex-1 font-mono"
        placeholder="CVE-2026-1234"
        i18n-placeholder
        [value]="id()"
        (input)="id.set($any($event.target).value)"
      />
      <button hlmBtn type="submit" class="h-11 px-6" i18n>Find</button>
    </form>
  `,
})
export class AdvisoryQuestion {
  private readonly router = inject(Router);

  /** The id already asked, if any. */
  public readonly asked = input('');

  protected readonly id = linkedSignal(() => this.asked());

  protected find(event: Event): void {
    event.preventDefault();
    const id = this.id().trim();
    if (id) {
      void this.router.navigate(['/supply/affected', id]);
    }
  }
}
