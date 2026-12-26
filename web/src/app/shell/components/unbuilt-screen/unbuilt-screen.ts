import { ChangeDetectionStrategy, Component, input } from '@angular/core';

/** Holds a rail entry's place until its screen is built: its name and the question it serves. */
@Component({
  selector: 'vb-unbuilt-screen',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex flex-col gap-2 p-6 lg:px-10 lg:pt-8 lg:pb-10">
      <h1 class="text-2xl font-semibold">{{ heading() }}</h1>
      @if (question()) {
        <p class="text-muted-foreground">{{ question() }}</p>
      }
      <p class="text-muted-foreground text-sm" i18n>This screen is not built yet.</p>
    </section>
  `,
})
export class UnbuiltScreen {
  readonly heading = input.required<string>();
  readonly question = input<string>();
}
