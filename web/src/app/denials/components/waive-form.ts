import { ChangeDetectionStrategy, Component, input, output, signal } from '@angular/core';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmInputImports } from '@spartan-ng/helm/input';

type Problem = components['schemas']['Problem'];

/** Asks why and until which day before the waiver the denial offers is granted. */
@Component({
  selector: 'vb-waive-form',
  imports: [HlmButtonImports, HlmInputImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form class="flex flex-col gap-3" (submit)="submitted($event)">
      <label for="waiver-justification" class="text-sm font-medium" i18n>Why (required)</label>
      <textarea
        id="waiver-justification"
        class="border-input bg-background min-h-24 rounded-md border p-2 text-sm"
        required
        (input)="justification.set($any($event.target).value)"
      ></textarea>
      <label for="waiver-expires" class="text-sm font-medium" i18n>Expires on (required)</label>
      <input
        hlmInput
        id="waiver-expires"
        type="date"
        required
        (input)="expiresOn.set($any($event.target).value)"
      />
      @if (refusal(); as refusal) {
        <p role="alert" class="text-destructive text-sm">{{ refusal.detail }}</p>
      }
      <button hlmBtn type="submit" class="self-start" i18n>Grant waiver</button>
    </form>
  `,
})
export class WaiveForm {
  readonly refusal = input<Problem | undefined>();
  readonly granted = output<{ justification: string; expiresOn: string }>();

  protected readonly justification = signal('');
  protected readonly expiresOn = signal('');

  protected submitted(event: Event): void {
    event.preventDefault();
    this.granted.emit({ justification: this.justification(), expiresOn: this.expiresOn() });
  }
}
