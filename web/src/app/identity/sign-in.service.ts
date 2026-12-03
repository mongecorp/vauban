import { HttpErrorResponse } from '@angular/common/http';
import { DOCUMENT, inject, Injectable, InjectionToken } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { components } from '@contract';
import { catchError, map, of } from 'rxjs';
import { IdentityService } from './identity.service';

type Affordance = components['schemas']['Affordance'];
type NoSessionView = components['schemas']['NoSessionView'];

/** The page itself, which a sign-in through the provider leaves rather than calls. */
export const PAGE = new InjectionToken<Pick<Location, 'assign'>>('page', {
  factory: () => inject(DOCUMENT).location,
});

const PROBLEM = 'urn:vauban:problem:';

const REFUSALS: Readonly<Record<string, string>> = {
  [`${PROBLEM}provider-sign-in-unknown`]:
    'This sign-in has ended or was never started here. Sign in again.',
  [`${PROBLEM}provider-token-refused`]:
    "The identity provider's answer could not be verified. Sign in again.",
  [`${PROBLEM}provider-unavailable`]:
    'The identity provider could not be reached. Try again in a moment.',
  [`${PROBLEM}provider-second-factor-missing`]:
    'This install requires a second factor, and the identity provider did not say you used one. Sign in at the provider with a second factor.',
  [`${PROBLEM}provider-name-invalid`]:
    'The identity provider gave no name Vauban can use. Ask an administrator.',
  [`${PROBLEM}provider-principal-inactive`]: 'This account is not active. Ask an administrator.',
  [`${PROBLEM}provider-name-taken`]:
    'Another account holds the name the identity provider gave. Ask an administrator.',
  [`${PROBLEM}identity-unavailable`]: 'Signing in is unavailable for now. Try again in a moment.',
};

const UNKNOWN_REFUSAL = 'Signing in did not complete. Sign in again.';

function offeredProvider(view: NoSessionView): Affordance | undefined {
  return 'signInWithProvider' in view.affordances
    ? (view.affordances.signInWithProvider ?? undefined)
    : undefined;
}

@Injectable()
export class SignIn {
  private readonly identity = inject(IdentityService);
  private readonly page = inject(PAGE);

  /** The sign-in through the identity provider, when the signed-out view offers one. */
  readonly withProvider = toSignal(
    this.identity.session().pipe(
      map(() => undefined),
      catchError((answer: HttpErrorResponse) =>
        of(answer.status === 401 ? offeredProvider(answer.error as NoSessionView) : undefined),
      ),
    ),
  );

  /** Leaves for the provider: the browser itself goes, not a call. */
  follow(affordance: Affordance): void {
    this.page.assign(affordance.href);
  }

  /** Why a sign-in was refused, in words of Vauban's own: never the problem it was given. */
  refusal(problem: string | undefined): string | undefined {
    if (problem === undefined) {
      return undefined;
    }
    return Object.hasOwn(REFUSALS, problem) ? REFUSALS[problem] : UNKNOWN_REFUSAL;
  }
}
