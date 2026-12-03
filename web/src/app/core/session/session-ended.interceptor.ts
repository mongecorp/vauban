import { HttpErrorResponse, HttpInterceptorFn, HttpRequest } from '@angular/common/http';
import { inject } from '@angular/core';
import { Router } from '@angular/router';
import { tap } from 'rxjs';
import { Session } from './session';

function endsTheSession(request: HttpRequest<unknown>, refusal: unknown): boolean {
  return (
    refusal instanceof HttpErrorResponse &&
    refusal.status === 401 &&
    request.url.startsWith('/api/')
  );
}

/** Any 401 from the API ends the session, and the SPA goes to sign in, to return where it was. */
export const endsSessionOnUnauthorized: HttpInterceptorFn = (request, next) => {
  const session = inject(Session);
  const router = inject(Router);
  return next(request).pipe(
    tap({
      error: (refusal: unknown) => {
        if (!session.isAuthenticated() || !endsTheSession(request, refusal)) {
          return;
        }
        const wasOn = router.url;
        void session
          .end()
          .then(() =>
            router.navigate(['/login'], { queryParams: { return: wasOn, session: 'ended' } }),
          );
      },
    }),
  );
};
