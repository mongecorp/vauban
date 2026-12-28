import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { components } from '@contract';
import { PutOffLayers } from '@core/put-off-layers/put-off-layers';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { signAttention } from '@shared/signs';
import { Banner } from './banner';
import { spoken } from './spoken';

type DegradedLayer = components['schemas']['DegradedLayer'];
type OverviewDegradation = components['schemas']['OverviewDegradation'];

/** A layer degraded because its signal breaches: since how long, and what still works. */
interface Degradation {
  readonly layer: DegradedLayer;
  readonly title: string;
  readonly stillWorks: string;
}

function degradation(degraded: OverviewDegradation): Degradation {
  const span = degraded.forSeconds == null ? undefined : spoken(degraded.forSeconds);
  switch (degraded.layer) {
    case 'advisoryFeeds':
      return {
        layer: degraded.layer,
        title: span
          ? $localize`Degraded: advisory feeds, for ${span}:for:`
          : $localize`Degraded: advisory feeds`,
        stillWorks: $localize`Pulls and pushes are served, and artefacts are judged against the advisory set last synced.`,
      };
    case 'eventDelivery':
      return {
        layer: degraded.layer,
        title: span
          ? $localize`Degraded: event delivery, for ${span}:for:`
          : $localize`Degraded: event delivery`,
        stillWorks: $localize`Pulls and pushes are served. What is pushed is composed and judged once its delivery succeeds: when delivery catches up, or when one given up on is released. Until then, an enforced repository does not serve it, and any other serves it without a verdict.`,
      };
    case 'pullEnforcement':
      return {
        layer: degraded.layer,
        title: span
          ? $localize`Degraded: pull enforcement, for ${span}:for:`
          : $localize`Degraded: pull enforcement`,
        stillWorks: $localize`In repositories that enforce policy, a pull is refused for now when policy could not be asked: it can be retried, and it is not a policy refusal. A pull whose artefact policy could not evaluate is served without a verdict. Other repositories serve as usual.`,
      };
  }
}

/** A banner over the page for each degraded layer not put off, announced politely. */
@Component({
  selector: 'vb-degraded-banners',
  imports: [Banner, NgIcon],
  providers: [provideIcons({ signAttention })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div role="status" aria-live="polite">
      @for (degraded of shown(); track degraded.layer) {
        <vb-banner degraded [title]="degraded.title" (putOff)="putOff.putOff(degraded.layer)">
          <ng-icon
            bannerSign
            name="signAttention"
            class="text-undetermined mt-0.5"
            aria-hidden="true"
          />
          <p class="max-w-[72ch]">{{ degraded.stillWorks }}</p>
        </vb-banner>
      }
    </div>
  `,
})
export class DegradedBanners {
  protected readonly putOff = inject(PutOffLayers);

  public readonly degraded = input.required<readonly OverviewDegradation[]>();

  protected readonly shown = computed(() =>
    this.degraded()
      .filter((degraded) => !this.putOff.layers().includes(degraded.layer))
      .map(degradation),
  );
}
