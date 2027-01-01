import { CanMatchFn, ResolveFn, Routes, UrlMatchResult, UrlSegment } from '@angular/router';
import { asksBeforeLosingASecret } from '@shared/leave-guard';
import { landsOnGetStartedWhileIncomplete } from './shell/lands-on-get-started.guard';
import { admitsTheAuthenticated, isSignedIn } from '@core/session/authenticated.guard';

/** A repository's name, path-like, as the rest of the path: `released/team-a`. */
export function repositoryName(segments: UrlSegment[]): UrlMatchResult | null {
  if (segments.length === 0) {
    return null;
  }
  const name = segments.map((segment) => segment.path).join('/');
  return { consumed: segments, posParams: { name: new UrlSegment(name, {}) } };
}

/** A repository's page is titled with the repository's name. */
export const repositoryTitle: ResolveFn<string> = (route) => route.paramMap.get('name') ?? '';

/** The root is the overview's: the screens before signing in each have a name. */
const namesAScreen: CanMatchFn = (_, segments) => segments.length > 0;

const noSuchPage = () => import('./no-such-page/no-such-page').then((m) => m.NoSuchPage);

const unbuilt = () =>
  import('./shell/components/unbuilt-screen/unbuilt-screen').then((m) => m.UnbuiltScreen);

export const routes: Routes = [
  { path: 'supply', redirectTo: '' },
  {
    path: '',
    canMatch: [namesAScreen],
    loadChildren: () => import('./identity/identity.routes').then((m) => m.ROUTES),
  },
  {
    path: '',
    canActivate: [admitsTheAuthenticated],
    loadComponent: () => import('./shell/frame').then((m) => m.Frame),
    children: [
      {
        path: 'start',
        title: $localize`Get started`,
        loadComponent: () => import('./get-started/get-started').then((m) => m.GetStarted),
        data: { trail: $localize`Get started` },
      },
      {
        path: '',
        title: $localize`Overview`,
        canActivate: [landsOnGetStartedWhileIncomplete],
        loadComponent: () => import('./overview/overview').then((m) => m.Overview),
        data: { trail: $localize`Overview` },
      },
      {
        path: 'artefacts',
        title: $localize`Artefacts`,
        loadComponent: () => import('./artefacts/artefacts').then((m) => m.Artefacts),
        data: { trail: $localize`Artefacts` },
      },
      {
        path: 'artefacts/:digest',
        title: $localize`Artefact`,
        loadComponent: () => import('./artefacts/artefact').then((m) => m.Artefact),
        data: { trail: $localize`Artefact` },
      },
      {
        path: 'affected',
        title: $localize`Find affected`,
        loadComponent: () => import('./affected/find-affected').then((m) => m.FindAffected),
        data: { trail: $localize`Find affected` },
      },
      {
        path: 'affected/:id',
        title: $localize`Affected`,
        loadComponent: () => import('./affected/affected').then((m) => m.Affected),
        data: { trail: $localize`Affected` },
      },
      {
        path: 'findings',
        title: $localize`Findings`,
        loadComponent: () => import('./findings/findings').then((m) => m.Findings),
        data: { trail: $localize`Findings`, heading: $localize`Findings` },
      },
      {
        path: 'policies',
        title: $localize`Policies`,
        loadComponent: () => import('./policies/policies').then((m) => m.Policies),
        data: { trail: $localize`Policies` },
      },
      {
        path: 'advisories',
        data: { trail: $localize`Advisories` },
        children: [
          {
            path: '',
            title: $localize`Advisories`,
            loadComponent: () => import('./advisories/advisories').then((m) => m.Advisories),
          },
          {
            path: ':version',
            title: $localize`Advisory set`,
            loadComponent: () => import('./advisory-set/advisory-set').then((m) => m.AdvisorySet),
            data: { trail: $localize`Advisory set` },
          },
        ],
      },
      {
        path: 'denials/:reference',
        title: $localize`Denial`,
        loadComponent: () => import('./denials/denial').then((m) => m.Denial),
        data: { trail: $localize`Denial` },
      },
      {
        path: 'waivers',
        title: $localize`Waivers`,
        loadComponent: () => import('./waivers/waivers').then((m) => m.Waivers),
        data: { trail: $localize`Waivers` },
      },
      {
        path: 'repositories',
        data: { trail: $localize`Repositories` },
        children: [
          {
            path: '',
            title: $localize`Repositories`,
            loadComponent: () => import('./repositories/repositories').then((m) => m.Repositories),
          },
          {
            matcher: repositoryName,
            title: repositoryTitle,
            loadComponent: () => import('./repositories/repository').then((m) => m.Repository),
            data: { trail: $localize`Repository` },
          },
        ],
      },
      {
        path: 'audit',
        title: $localize`Audit`,
        loadComponent: () => import('./audit/audit').then((m) => m.Audit),
        data: { trail: $localize`Audit` },
      },
      {
        path: 'settings',
        data: { trail: $localize`Settings` },
        children: [
          {
            path: '',
            title: $localize`Settings`,
            loadComponent: () => import('./settings/settings').then((m) => m.Settings),
          },
          {
            path: 'feeds',
            title: $localize`Feeds`,
            loadComponent: () => import('./feeds/feeds').then((m) => m.Feeds),
            data: { trail: $localize`Feeds` },
          },
          {
            path: 'principals',
            title: $localize`Principals`,
            loadComponent: () => import('./principals/principals').then((m) => m.Principals),
            canDeactivate: [asksBeforeLosingASecret],
            data: { trail: $localize`Principals` },
          },
          {
            path: 'second-factors',
            title: $localize`Your second factors`,
            loadComponent: () =>
              import('./second-factors/second-factors').then((m) => m.SecondFactors),
            data: { trail: $localize`Second factors` },
          },
          {
            path: 'service-accounts',
            title: $localize`Service accounts`,
            loadComponent: () =>
              import('./service-accounts/service-accounts').then((m) => m.ServiceAccounts),
            canDeactivate: [asksBeforeLosingASecret],
            data: { trail: $localize`Service accounts` },
          },
          {
            path: 'storage',
            title: $localize`Storage and cache`,
            loadComponent: () =>
              import('./storage-and-cache/storage-and-cache').then((m) => m.StorageAndCache),
            data: { trail: $localize`Storage and cache` },
          },
          {
            path: 'tokens',
            title: $localize`Get set up`,
            loadComponent: () => import('./get-set-up/get-set-up').then((m) => m.GetSetUp),
            canDeactivate: [asksBeforeLosingASecret],
            data: { trail: $localize`Get set up` },
          },
        ],
      },
      {
        path: '**',
        canMatch: [isSignedIn],
        title: $localize`No such page`,
        loadComponent: noSuchPage,
        data: { trail: $localize`No such page` },
      },
    ],
  },
  {
    path: '**',
    loadComponent: () =>
      import('./identity/pages/authentication').then((m) => m.AuthenticationPage),
    children: [{ path: '**', title: $localize`No such page`, loadComponent: noSuchPage }],
  },
];
