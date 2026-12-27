import { Routes } from '@angular/router';
import { DrawingName } from '@shared/drawing';

export const ROUTES: Routes = [
  {
    path: '',
    loadComponent: () => import('./pages/authentication').then((m) => m.AuthenticationPage),
    data: { drawing: 'signin' satisfies DrawingName },
    children: [
      {
        path: 'login',
        title: $localize`Sign in`,
        loadComponent: () => import('./components/login-form').then((m) => m.LoginForm),
      },
      {
        path: 'join',
        title: $localize`Join`,
        loadComponent: () => import('./components/join-form').then((m) => m.JoinForm),
        data: { drawing: 'gate-served' satisfies DrawingName },
      },
      {
        path: 'reset',
        title: $localize`Reset password`,
        loadComponent: () => import('./components/reset-form').then((m) => m.ResetForm),
      },
      {
        path: 'signup',
        title: $localize`Sign up`,
        loadComponent: () => import('./components/signup-form').then((m) => m.SignupForm),
      },
    ],
  },
];
