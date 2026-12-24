import { HttpErrorResponse } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { PasswordResetService } from './password-reset.service';

type WeakPasswordProblem = components['schemas']['WeakPasswordProblem'];

/** Why a reset was refused: what the server said, and what the estimator suggests. */
export interface ResetRefusal {
  readonly detail: string;
  readonly suggestions: readonly string[];
  /** The link no longer opens: it was used, withdrawn or it expired. */
  readonly isSpent: boolean;
}

const UNAVAILABLE: ResetRefusal = {
  detail: $localize`Resetting a password is unavailable for now. Try again in a moment.`,
  suggestions: [],
  isSpent: false,
};

/** Setting a new password by the reset link a person was handed, as the home offers it. */
@Injectable()
export class PasswordReset {
  private readonly server = inject(PasswordResetService);
  private readonly home = inject(ApiHome);

  /** Whom the link carrying `secret` is for, where the home offers to look it up; a refusal
   * answers why it no longer works, none that it cannot be looked up here. */
  async lookUp(secret: string): Promise<{ name: string } | ResetRefusal | undefined> {
    const offered = this.home.affordances().passwordResetLookups;
    if (!offered) {
      return undefined;
    }
    try {
      return await firstValueFrom(this.server.lookUp(offered, { secret }));
    } catch (refusal) {
      return refusalOf(refusal);
    }
  }

  /** Sets the chosen password with `secret`; a refusal answers why, none that it is set. */
  async reset(secret: string, password: string): Promise<ResetRefusal | undefined> {
    const offered = this.home.affordances().passwordResetUses;
    if (!offered) {
      return UNAVAILABLE;
    }
    try {
      await firstValueFrom(this.server.reset(offered, { secret, password }));
      return undefined;
    } catch (refusal) {
      return refusalOf(refusal);
    }
  }
}

function refusalOf(refusal: unknown): ResetRefusal {
  const problem =
    refusal instanceof HttpErrorResponse ? (refusal.error as WeakPasswordProblem | null) : null;
  if (!problem?.detail) {
    return UNAVAILABLE;
  }
  return {
    detail: problem.detail,
    suggestions: problem.suggestions ?? [],
    isSpent: problem.status === 404,
  };
}
