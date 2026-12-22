import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { components } from '@contract';
import { UpstreamStanding } from './upstream-standing';

type RepositorySummaryView = components['schemas']['RepositorySummaryView'];

/** Where a repository in the list takes what it serves from: its upstream, or its members. */
@Component({
  selector: 'vb-repository-source',
  imports: [UpstreamStanding],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (repository().upstream; as upstream) {
      <p class="text-muted-foreground text-xs wrap-break-word">
        <ng-container i18n>From {{ withoutHttps(upstream) }}</ng-container>
        @if (repository().upstreamStanding; as standing) {
          · <vb-upstream-standing [standing]="standing" />
        }
      </p>
    }
    @if (resolution(); as resolution) {
      <p class="text-muted-foreground text-xs wrap-break-word">{{ resolution }}</p>
    }
  `,
})
export class RepositorySource {
  public readonly repository = input.required<RepositorySummaryView>();

  protected readonly resolution = computed(() => {
    const members = this.repository().resolutionOrder;
    const last = members.at(-1);
    if (!last) {
      return undefined;
    }
    const before = members.slice(0, -1).join(', ');
    return before
      ? $localize`Resolves through ${before}:members:, then ${last}:last:`
      : $localize`Resolves through ${last}:member:`;
  });

  /** An upstream as people name it: HTTPS goes without saying, anything else is said. */
  protected withoutHttps(upstream: string): string {
    return upstream.replace(/^https:\/\//, '');
  }
}
