import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { Session } from './session';

/** The frame's guard: it reads the session held at the root, and nothing else. */
export const admitsTheAuthenticated: CanActivateFn = (_, target) =>
  inject(Session).isAuthenticated() ||
  inject(Router).createUrlTree(['/login'], { queryParams: { return: target.url } });
