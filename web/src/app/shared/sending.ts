import { Directive, input } from '@angular/core';

/** Says a button is busy while it sends, and leaves it the focus a disabled button loses. */
@Directive({
  selector: 'button[vbSending]',
  host: {
    class: 'aria-disabled:opacity-50',
    '[attr.aria-busy]': "vbSending() ? 'true' : null",
    '[attr.aria-disabled]': "vbSending() ? 'true' : null",
  },
})
export class Sending {
  public readonly vbSending = input.required<boolean>();
}
