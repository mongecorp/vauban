import { Routes } from '@angular/router';
import { admitsTheAuthenticated } from '@core/session/authenticated.guard';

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
        loadComponent: unbuilt,
        data: { heading: 'Overview', question: 'How is my platform working today?' },
      },
      {
        path: 'artefacts',
        title: 'Artefacts',
        loadComponent: unbuilt,
        data: {
          trail: 'Artefacts',
          heading: 'Artefacts',
          question: 'What is available in Vauban?',
        },
      },
      {
        path: 'affected',
        title: 'Find affected',
        loadComponent: unbuilt,
        data: { trail: 'Find affected', heading: 'Find affected', question: 'What is affected?' },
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
        loadComponent: unbuilt,
        data: { trail: 'Policies', heading: 'Policies' },
      },
      {
        path: 'waivers',
        title: 'Waivers',
        loadComponent: () => import('./waivers/waivers').then((m) => m.Waivers),
        data: { trail: 'Waivers' },
      },
      {
        path: 'repositories',
        title: 'Repositories',
        loadComponent: unbuilt,
        data: { trail: 'Repositories', heading: 'Repositories' },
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
