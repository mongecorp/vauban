import { computed, DOCUMENT, inject, Injectable, InjectionToken } from '@angular/core';
import { Router } from '@angular/router';
import { components } from '@contract';
import { applicationPath } from '@core/session/return-url';
import { Session } from '@core/session/session';

type Affordance = components['schemas']['Affordance'];
type SignInCredentials = components['schemas']['SignIn'];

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

const UNAVAILABLE = REFUSALS[`${PROBLEM}identity-unavailable`];

const OVERVIEW = '/supply';

@Injectable()
export class SignIn {
  private readonly session = inject(Session);
  private readonly router = inject(Router);
  private readonly page = inject(PAGE);

  private readonly offered = computed(() => {
    const state = this.session.state();
    return state.status === 'anonymous' ? state.view?.affordances : undefined;
  });

  /** The sign-in through the identity provider, when the signed-out view offers one. */
  readonly withProvider = computed(() => this.offered()?.signInWithProvider ?? undefined);

  readonly isSignUpOffered = computed(() => !!this.offered()?.signUp);

  /** A session pending its second factor, as the server describes it. */
  readonly pending = computed(() => {
    const state = this.session.state();
    return state.status === 'pending' ? state.view : undefined;
  });

  /** Signs in and returns where the person was; a refusal answers why, in words. */
  async submit(
    credentials: SignInCredentials,
    returnTo: string | undefined,
  ): Promise<string | undefined> {
    const problem = await this.session.signIn(credentials);
    if (this.session.isAuthenticated()) {
      await this.router.navigateByUrl(applicationPath(returnTo) ?? OVERVIEW);
      return undefined;
    }
    return this.pending() ? undefined : (problem?.detail ?? UNAVAILABLE);
  }

  signOut(): Promise<void> {
    return this.session.signOut();
  }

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
