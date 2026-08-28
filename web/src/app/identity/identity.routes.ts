import { Routes } from '@angular/router';

export const ROUTES: Routes = [
  {
    path: '',
    loadComponent: () => import('./pages/authentication').then((m) => m.AuthenticationPage),
    children: [
      { path: '', redirectTo: 'login', pathMatch: 'full' },
      {
        path: 'login',
        title: 'Login',
        loadComponent: () => import('./components/login-form').then((m) => m.LoginForm),
      },
      {
        path: 'signup',
        title: 'Sign up',
        loadComponent: () => import('./components/signup-form').then((m) => m.SignupForm),
      },
    ],
  },
];
