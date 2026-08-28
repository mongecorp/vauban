import { Routes } from '@angular/router';

export const routes: Routes = [
  {
    path: '',
    loadChildren: () => import('./identity/identity.routes').then((m) => m.ROUTES),
  },
];
