import { inject } from '@angular/core';
import { CanActivateFn, CanMatchFn, Router } from '@angular/router';
import { Session } from './session';

/** The frame's guard: it reads the session held at the root, and nothing else. */
export const admitsTheAuthenticated: CanActivateFn = (_, target) =>
  inject(Session).isAuthenticated() ||
  inject(Router).createUrlTree(['/login'], { queryParams: { return: target.url } });

/** Keeps an address nothing answers in the frame for a signed-in person, and out of it otherwise. */
export const isSignedIn: CanMatchFn = () => inject(Session).isAuthenticated();
