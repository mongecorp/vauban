import { ChangeDetectionStrategy, Component } from '@angular/core';
import { AdvisoryQuestion } from './components/advisory-question';

/** Find affected: the question, asked by an advisory id. */
@Component({
  selector: 'vb-find-affected',
  imports: [AdvisoryQuestion],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex max-w-2xl flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Find affected</h1>
        <p class="text-muted-foreground" i18n>
          What is affected? Ask by a CVE, a GHSA or a feed's id.
        </p>
      </header>
      <div class="flex flex-col gap-2">
        <vb-advisory-question />
        <p class="text-muted-foreground text-sm" i18n>
          For example <code class="text-foreground">CVE-2026-1234</code>,
          <code class="text-foreground">GHSA-7fh5-64p2-3v2j</code>, or a feed’s own id.
        </p>
      </div>
    </section>
  `,
})
export class FindAffected {}
