import { formatDate } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  input,
  LOCALE_ID,
} from '@angular/core';
import { components } from '@contract';
import { Sign } from '@shared/sign';

type UpstreamStandingView = components['schemas']['UpstreamStandingView'];

const SINCE = 'yyyy-MM-dd HH:mm';

/** Whether a remote's upstream answered when last asked, and since when, in words. */
@Component({
  selector: 'vb-upstream-standing',
  imports: [Sign],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (standing().kind === 'servingFromCache') {
      <vb-sign name="signAttention" class="align-text-bottom" />
    }
    {{ said() }}
  `,
})
export class UpstreamStanding {
  public readonly standing = input.required<UpstreamStandingView>();

  private readonly locale = inject(LOCALE_ID);

  protected readonly said = computed(() => {
    const { kind, since: at } = this.standing();
    const since = at ? $localize`${formatDate(at, SINCE, this.locale, 'UTC')}:moment: UTC` : '';
    switch (kind) {
      case 'reachable':
        return $localize`Reachable since ${since}:since:`;
      case 'servingFromCache':
        return $localize`Unreachable — serving from cache since ${since}:since:`;
      default:
        return $localize`Not asked yet`;
    }
  });
}
