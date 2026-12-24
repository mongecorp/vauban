import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { expanded } from '@core/api-home/uri-template';
import { firstValueFrom } from 'rxjs';
import { AdvisorySetService } from './advisory-set.service';

type AdvisoryFeedView = components['schemas']['AdvisoryFeedView'];
type AdvisorySetChangesView = components['schemas']['AdvisorySetChangesView'];
type Problem = components['schemas']['Problem'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`The advisory set cannot be read for now. Try again in a moment.`,
  status: 503,
};

/** One advisory set: what it changed, what that did to released artefacts, how fresh the feeds are. */
@Injectable()
export class AdvisorySetPage {
  private readonly server = inject(AdvisorySetService);
  private readonly home = inject(ApiHome);

  readonly changes = signal<AdvisorySetChangesView | undefined>(undefined);
  readonly feeds = signal<AdvisoryFeedView[] | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  /** How many advisories the set changed beyond those it lists. */
  readonly unlistedAdvisories = computed(() => {
    const changes = this.changes();
    return changes ? changes.changedAdvisoryCount - changes.changedAdvisories.length : 0;
  });

  async load(version: string): Promise<void> {
    await Promise.all([this.readChanges(version), this.readFeeds()]);
  }

  private async readChanges(version: string): Promise<void> {
    const template = this.home.affordances().advisorySet;
    if (!template) {
      if (this.home.isUnreadable()) {
        this.refusal.set(UNAVAILABLE);
      }
      return;
    }
    try {
      const href = expanded(template.href, { version });
      this.changes.set(await firstValueFrom(this.server.changes(template.method, href)));
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      this.refusal.set(problem?.detail ? problem : UNAVAILABLE);
    }
  }

  private async readFeeds(): Promise<void> {
    const offered = this.home.affordances().advisoryFeeds;
    if (!offered) {
      return;
    }
    try {
      this.feeds.set((await firstValueFrom(this.server.feeds(offered))).feeds);
    } catch {
      return;
    }
  }
}
