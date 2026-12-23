import { computed, inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';

type Problem = components['schemas']['Problem'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`Settings cannot be read for now. Try again in a moment.`,
  status: 503,
};

/** A Settings area, and what it is for. */
export interface SettingsArea {
  readonly name: string;
  readonly path: string;
  readonly purpose: string;
}

/** The Settings areas this install offers: each one the home leads to any of the reads of. */
@Injectable()
export class SettingsAreas {
  private readonly home = inject(ApiHome);

  /** Why the areas cannot be told: the home could not be read. */
  readonly refusal = computed(() => (this.home.isUnreadable() ? UNAVAILABLE : undefined));

  readonly areas = computed<SettingsArea[]>(() => {
    const offered = this.home.affordances();
    const areas: SettingsArea[] = [];
    if (
      offered.invitations ||
      offered.signUpRequests ||
      offered.secondFactorPolicy ||
      offered.principals
    ) {
      areas.push({
        name: $localize`Principals`,
        path: '/supply/settings/principals',
        purpose: $localize`Who joins the install, and how everyone signs in.`,
      });
    }
    if (offered.serviceAccounts) {
      areas.push({
        name: $localize`Service accounts`,
        path: '/supply/settings/service-accounts',
        purpose: $localize`Principals that hold grants and tokens for automation, and never sign in.`,
      });
    }
    if (offered.advisoryFeeds || offered.outboundDestinations) {
      areas.push({
        name: $localize`Feeds`,
        path: '/supply/settings/feeds',
        purpose: $localize`Where advisories come from, and every destination Vauban connects to.`,
      });
    }
    if (offered.cacheSignals) {
      areas.push({
        name: $localize`Storage and cache`,
        path: '/supply/settings/storage',
        purpose: $localize`What the read cache did for the pulls it served.`,
      });
    }
    return areas;
  });
}
