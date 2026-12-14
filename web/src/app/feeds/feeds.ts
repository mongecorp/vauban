import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, inject, OnInit } from '@angular/core';
import { Refusal } from '@shared/refusal';
import { InstallConnections } from './install-connections';

const INSTANT = 'yyyy-MM-dd HH:mm';

/** Feeds: where advisories come from, and every destination Vauban reaches. */
@Component({
  selector: 'vb-feeds',
  imports: [DatePipe, Refusal],
  providers: [InstallConnections],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex max-w-3xl flex-col gap-8 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Feeds</h1>
        <p class="text-muted-foreground" i18n>
          Where advisories come from, and every destination Vauban connects to.
        </p>
      </header>
      @if (!connections.isOffered()) {
        <p class="text-muted-foreground" i18n>
          This install offers no feeds or destinations to read.
        </p>
      }
      @if (connections.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (connections.feeds(); as synced) {
        <section aria-labelledby="advisory-feeds" class="flex flex-col gap-3">
          <h2
            id="advisory-feeds"
            class="text-muted-foreground text-xs font-semibold uppercase"
            i18n
          >
            Advisory feeds
          </h2>
          @if (synced.advisorySet.committedAt; as committedAt) {
            <p class="text-sm" i18n>
              Advisory set {{ synced.advisorySet.version }}, committed
              {{ committedAt | date: instant : 'UTC' }} UTC
            </p>
          }
          <table aria-label="Advisory feeds" i18n-aria-label class="w-full text-left text-sm">
            <thead class="text-muted-foreground text-xs uppercase">
              <tr>
                <th scope="col" class="p-2" i18n>Feed</th>
                <th scope="col" class="p-2" i18n>Last refreshed</th>
              </tr>
            </thead>
            <tbody class="divide-y">
              @for (feed of synced.feeds; track feed.name) {
                <tr>
                  <td class="p-2">{{ feed.name }}</td>
                  <td class="p-2" i18n>{{ feed.lastRefreshedAt | date: instant : 'UTC' }} UTC</td>
                </tr>
              } @empty {
                <tr>
                  <td colspan="2" class="text-muted-foreground p-2" i18n>
                    No feed has synced yet.
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </section>
      }
      @if (connections.outbound(); as outbound) {
        <section aria-labelledby="outbound-destinations" class="flex flex-col gap-3">
          <h2
            id="outbound-destinations"
            class="text-muted-foreground text-xs font-semibold uppercase"
            i18n
          >
            Outbound destinations
          </h2>
          <p class="text-muted-foreground text-sm" i18n>
            Every setting that names a destination, and where this server was told it leads.
          </p>
          <table
            aria-label="Outbound destinations"
            i18n-aria-label
            class="w-full table-fixed text-left text-sm"
          >
            <thead class="text-muted-foreground text-xs uppercase">
              <tr>
                <th scope="col" class="p-2" i18n>Setting</th>
                <th scope="col" class="p-2" i18n>Leads to</th>
              </tr>
            </thead>
            <tbody class="divide-y">
              @for (outbound of outbound.settings; track outbound.setting) {
                <tr>
                  <td class="p-2 font-mono text-xs break-all">{{ outbound.setting }}</td>
                  @if (outbound.destinations.length) {
                    <td class="p-2">{{ outbound.destinations.join(', ') }}</td>
                  } @else {
                    <td class="text-muted-foreground p-2" i18n>Not set</td>
                  }
                </tr>
              }
            </tbody>
          </table>
        </section>
      }
    </section>
  `,
})
export class Feeds implements OnInit {
  protected readonly connections = inject(InstallConnections);
  protected readonly instant = INSTANT;

  ngOnInit(): Promise<void> {
    return this.connections.load();
  }
}
