import { Routes } from '@angular/router';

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
    loadComponent: () => import('./shell/frame').then((m) => m.Frame),
    children: [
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
        data: { heading: 'Artefacts', question: 'What is available in Vauban?' },
      },
      {
        path: 'affected',
        title: 'Find affected',
        loadComponent: unbuilt,
        data: { heading: 'Find affected', question: 'What is affected?' },
      },
      {
        path: 'findings',
        title: 'Findings',
        loadComponent: unbuilt,
        data: { heading: 'Findings' },
      },
      {
        path: 'policies',
        title: 'Policies',
        loadComponent: unbuilt,
        data: { heading: 'Policies' },
      },
      { path: 'waivers', title: 'Waivers', loadComponent: unbuilt, data: { heading: 'Waivers' } },
      {
        path: 'repositories',
        title: 'Repositories',
        loadComponent: unbuilt,
        data: { heading: 'Repositories' },
      },
      { path: 'audit', title: 'Audit', loadComponent: unbuilt, data: { heading: 'Audit' } },
      {
        path: 'settings',
        title: 'Settings',
        loadComponent: unbuilt,
        data: { heading: 'Settings' },
      },
    ],
  },
];
