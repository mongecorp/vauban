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
    const withheld = this.unreadable(this.repository().withheldMembers);
    const last = members.at(-1);
    if (!last) {
      return withheld && $localize`Resolves through ${withheld}:withheld:`;
    }
    const before = members.slice(0, -1).join(', ');
    const named = before
      ? $localize`Resolves through ${before}:members:, then ${last}:last:`
      : $localize`Resolves through ${last}:member:`;
    return withheld ? $localize`${named}:named:, and ${withheld}:withheld:` : named;
  });

  /** The members the reader may not read, as many as there are; none when there are none. */
  private unreadable(count: number): string | undefined {
    if (count === 0) {
      return undefined;
    }
    return count === 1
      ? $localize`1 member you may not read`
      : $localize`${count}:count: members you may not read`;
  }

  /** An upstream as people name it: HTTPS goes without saying, anything else is said. */
  protected withoutHttps(upstream: string): string {
    return upstream.replace(/^https:\/\//, '');
  }
}
