import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { signAttention, signCheck, signCross, signQuestion } from './signs';

export type SignName = 'signAttention' | 'signCheck' | 'signCross' | 'signQuestion';

const COLOURS: Readonly<Record<SignName, string>> = {
  signAttention: 'text-undetermined',
  signCheck: 'text-compliant',
  signCross: 'text-refused',
  signQuestion: 'text-undetermined',
};

/** The sign beside a state said in words, in the state's colour. */
@Component({
  selector: 'vb-sign',
  imports: [NgIcon],
  providers: [provideIcons({ signAttention, signCheck, signCross, signQuestion })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    'aria-hidden': 'true',
    '[attr.data-sign]': 'name()',
    '[class]': '`inline-flex shrink-0 text-base ${colours[name()]}`',
  },
  template: `<ng-icon [name]="name()" />`,
})
export class Sign {
  protected readonly colours = COLOURS;

  public readonly name = input.required<SignName>();
}
