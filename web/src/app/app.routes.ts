import { Routes, UrlMatchResult, UrlSegment } from '@angular/router';
import { admitsTheAuthenticated } from '@core/session/authenticated.guard';

/** A repository's name, path-like, as the rest of the path: `released/team-a`. */
function repositoryName(segments: UrlSegment[]): UrlMatchResult | null {
  if (segments.length === 0) {
    return null;
  }
  const name = segments.map((segment) => segment.path).join('/');
  return { consumed: segments, posParams: { name: new UrlSegment(name, {}) } };
}

const unbuilt = () =>
  import('./shell/components/unbuilt-screen/unbuilt-screen').then((m) => m.UnbuiltScreen);

export const routes: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'supply' },
  {
    path: '',
    loadChildren: () => import('./identity/identity.routes').then((m) => m.ROUTES),
  },
  {
    path: 'supply',
    canActivate: [admitsTheAuthenticated],
    data: { trail: 'Supply' },
    loadComponent: () => import('./shell/frame').then((m) => m.Frame),
    children: [
      {
        path: 'start',
        title: 'Get started',
        loadComponent: () => import('./get-started/get-started').then((m) => m.GetStarted),
        data: { trail: 'Get started' },
      },
      {
        path: '',
        title: 'Overview',
        loadComponent: () => import('./overview/overview').then((m) => m.Overview),
      },
      {
        path: 'artefacts',
        title: 'Artefacts',
        loadComponent: () => import('./artefacts/artefacts').then((m) => m.Artefacts),
        data: { trail: 'Artefacts' },
      },
      {
        path: 'artefacts/:digest',
        title: 'Artefact',
        loadComponent: () => import('./artefacts/artefact').then((m) => m.Artefact),
        data: { trail: 'Artefact' },
      },
      {
        path: 'affected',
        title: 'Find affected',
        loadComponent: () => import('./affected/find-affected').then((m) => m.FindAffected),
        data: { trail: 'Find affected' },
      },
      {
        path: 'affected/:id',
        title: 'Affected',
        loadComponent: () => import('./affected/affected').then((m) => m.Affected),
        data: { trail: 'Affected' },
      },
      {
        path: 'findings',
        title: 'Findings',
        loadComponent: unbuilt,
        data: { trail: 'Findings', heading: 'Findings' },
      },
      {
        path: 'policies',
        title: 'Policies',
        loadComponent: () => import('./policies/policies').then((m) => m.Policies),
        data: { trail: 'Policies' },
      },
      {
        path: 'advisories/:version',
        title: 'Advisory set',
        loadComponent: () => import('./advisory-set/advisory-set').then((m) => m.AdvisorySet),
        data: { trail: 'Advisory set' },
      },
      {
        path: 'denials/:reference',
        title: 'Denial',
        loadComponent: () => import('./denials/denial').then((m) => m.Denial),
        data: { trail: 'Denial' },
      },
      {
        path: 'waivers',
        title: 'Waivers',
        loadComponent: () => import('./waivers/waivers').then((m) => m.Waivers),
        data: { trail: 'Waivers' },
      },
      {
        path: 'repositories',
        data: { trail: 'Repositories' },
        children: [
          {
            path: '',
            title: 'Repositories',
            loadComponent: () => import('./repositories/repositories').then((m) => m.Repositories),
          },
          {
            matcher: repositoryName,
            title: 'Repository',
            loadComponent: () => import('./repositories/repository').then((m) => m.Repository),
            data: { trail: 'Repository' },
          },
        ],
      },
      {
        path: 'audit',
        title: 'Audit',
        loadComponent: () => import('./audit/audit').then((m) => m.Audit),
        data: { trail: 'Audit' },
      },
      {
        path: 'settings',
        data: { trail: 'Settings' },
        children: [
          {
            path: '',
            title: 'Settings',
            loadComponent: () => import('./settings/settings').then((m) => m.Settings),
          },
          {
            path: 'feeds',
            title: 'Feeds',
            loadComponent: () => import('./feeds/feeds').then((m) => m.Feeds),
            data: { trail: 'Feeds' },
          },
          {
            path: 'principals',
            title: 'Principals',
            loadComponent: () => import('./principals/principals').then((m) => m.Principals),
            data: { trail: 'Principals' },
          },
          {
            path: 'second-factors',
            title: 'Your second factors',
            loadComponent: () =>
              import('./second-factors/second-factors').then((m) => m.SecondFactors),
            data: { trail: 'Second factors' },
          },
          {
            path: 'tokens',
            title: 'Get set up',
            loadComponent: () => import('./get-set-up/get-set-up').then((m) => m.GetSetUp),
            data: { trail: 'Get set up' },
          },
        ],
      },
    ],
  },
];
