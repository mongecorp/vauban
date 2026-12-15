import { inject } from '@angular/core';
import { ActivatedRouteSnapshot, CanActivateFn, RedirectCommand, Router } from '@angular/router';
import { Session } from './session';

/** Where an address nothing answers is shown: in the frame signed in, beside sign-in signed out. */
const NO_SUCH_PAGE = { inTheFrame: '/supply/no-such-page', signedOut: '/no-such-page' };

/** The frame's guard: it reads the session held at the root, and nothing else. */
export const admitsTheAuthenticated: CanActivateFn = (route, target) => {
  if (inject(Session).isAuthenticated()) {
    return true;
  }
  const router = inject(Router);
  if (isUnanswered(route)) {
    return keepingTheAddress(router, NO_SUCH_PAGE.signedOut, target.url);
  }
  return router.createUrlTree(['/login'], { queryParams: { return: target.url } });
};

/** An address nothing answers: shown in the frame to a signed-in person, the address kept. */
export const showsTheUnknownInTheFrame: CanActivateFn = (_, target) =>
  !inject(Session).isAuthenticated() ||
  keepingTheAddress(inject(Router), NO_SUCH_PAGE.inTheFrame, target.url);

function isUnanswered(route: ActivatedRouteSnapshot): boolean {
  let leaf = route;
  while (leaf.firstChild) {
    leaf = leaf.firstChild;
  }
  return leaf.routeConfig?.path === '**';
}

function keepingTheAddress(router: Router, shown: string, asked: string): RedirectCommand {
  return new RedirectCommand(router.parseUrl(shown), { browserUrl: asked });
}
