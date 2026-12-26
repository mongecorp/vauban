import { booleanAttribute, Directive, input } from '@angular/core';

/** The frame every screen shares: its padding, and the full measure or the reading one. */
@Directive({
  selector: 'section[vbPage]',
  host: {
    class: 'flex flex-col p-6 lg:px-10 lg:pt-8 lg:pb-10',
    '[class.max-w-7xl]': '!isReading()',
    '[class.max-w-3xl]': 'isReading()',
  },
})
export class Page {
  public readonly isReading = input(false, { alias: 'reading', transform: booleanAttribute });
}
