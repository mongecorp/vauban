import { ChangeDetectionStrategy, Component } from '@angular/core';
import { AdvisoryQuestion } from './components/advisory-question';
import { Drawing } from '@shared/drawing';
import { Page } from '@shared/page';

/** Find affected: the question, asked by an advisory id. */
@Component({
  selector: 'vb-find-affected',
  imports: [Page, AdvisoryQuestion, Drawing],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex flex-1 flex-col' },
  template: `
    <section vbPage reading class="gap-6">
      <header class="flex flex-col gap-1">
        <h1 class="page-title" i18n>Find affected</h1>
        <p class="text-muted-foreground text-sm" i18n>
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
    <vb-drawing name="watch" class="mt-auto ml-auto w-3/4 max-w-205 max-[75rem]:hidden" />
  `,
})
export class FindAffected {}
