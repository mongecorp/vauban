import { Routes } from '@angular/router';

export const ROUTES: Routes = [
  {
    path: '',
    loadComponent: () => import('./pages/authentication').then((m) => m.AuthenticationPage),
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
