import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Session } from '@core/session/session';
import { firstValueFrom } from 'rxjs';
import { SignUpService } from './sign-up.service';

type WeakPasswordProblem = components['schemas']['WeakPasswordProblem'];

/** The field a refusal is about, if it is about one. */
export type RefusedField = 'name' | 'password';

/** Why a request was not filed: what the server said, and what the estimator suggests. */
export interface SignUpRefusal {
  readonly detail: string;
  readonly suggestions: readonly string[];
  readonly field?: RefusedField;
}

const UNAVAILABLE: SignUpRefusal = {
  detail: $localize`Signing up is unavailable for now. Try again in a moment.`,
  suggestions: [],
};

const NAME_REFUSED = 'urn:vauban:problem:name-invalid';
const PASSWORD_REFUSED = 'urn:vauban:problem:password-';

/** Asking for an account, through the sign-up the signed-out view offers. */
@Injectable()
export class SignUpRequest {
  private readonly session = inject(Session);
  private readonly server = inject(SignUpService);

  private readonly offered = computed(() => {
    const state = this.session.state();
    return state.status === 'anonymous' ? (state.view?.affordances.signUp ?? undefined) : undefined;
  });

  readonly isOffered = computed(() => !!this.offered());

  /** Files a request for `name` and `password`; a refusal answers why. */
  async file(name: string, password: string): Promise<SignUpRefusal | undefined> {
    const offered = this.offered();
    if (!offered) {
      return UNAVAILABLE;
    }
    try {
      await firstValueFrom(this.server.request(offered, { name, password }));
      return undefined;
    } catch (refusal) {
      return refusalOf(refusal);
    }
  }
}

function refusalOf(refusal: unknown): SignUpRefusal {
  const problem =
    refusal instanceof HttpErrorResponse ? (refusal.error as WeakPasswordProblem | null) : null;
  if (!problem?.detail) {
    return UNAVAILABLE;
  }
  return {
    detail: problem.detail,
    suggestions: problem.suggestions ?? [],
    field: fieldOf(problem.type),
  };
}

function fieldOf(type: string): RefusedField | undefined {
  if (type === NAME_REFUSED) {
    return 'name';
  }
  return type.startsWith(PASSWORD_REFUSED) ? 'password' : undefined;
}
