import { Routes } from '@angular/router';

export const ROUTES: Routes = [
  {
    path: '',
    loadComponent: () => import('./pages/authentication').then((m) => m.AuthenticationPage),
    children: [
      {
        path: 'login',
        title: 'Sign in',
        loadComponent: () => import('./components/login-form').then((m) => m.LoginForm),
      },
      {
        path: 'join',
        title: 'Join',
        loadComponent: () => import('./components/join-form').then((m) => m.JoinForm),
      },
      {
        path: 'signup',
        title: 'Sign up',
        loadComponent: () => import('./components/signup-form').then((m) => m.SignupForm),
      },
    ],
  },
];
