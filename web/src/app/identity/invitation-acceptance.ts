import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable } from '@angular/core';
import { Router } from '@angular/router';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { Session } from '@core/session/session';
import { firstValueFrom } from 'rxjs';
import { InvitationAcceptanceService } from './invitation-acceptance.service';

type WeakPasswordProblem = components['schemas']['WeakPasswordProblem'];

/** Why joining was refused: what the server said, and what the estimator suggests. */
export interface JoinRefusal {
  readonly detail: string;
  readonly suggestions: readonly string[];
  /** The link no longer opens: it was used, withdrawn or it expired. */
  readonly isSpent: boolean;
}

const UNAVAILABLE: JoinRefusal = {
  detail: $localize`Joining is unavailable for now. Try again in a moment.`,
  suggestions: [],
  isSpent: false,
};

const OVERVIEW = '/supply';
const SIGN_IN = '/login';

/** Joining the install by the invitation a link carries, as the home offers it. */
@Injectable()
export class InvitationAcceptance {
  private readonly server = inject(InvitationAcceptanceService);
  private readonly home = inject(ApiHome);
  private readonly session = inject(Session);
  private readonly router = inject(Router);

  readonly isOffered = computed(() => !!this.home.affordances().invitationAcceptances);

  /** Joins with `secret` and the chosen password, then signs in; a refusal answers why. */
  async join(secret: string, password: string): Promise<JoinRefusal | undefined> {
    const offered = this.home.affordances().invitationAcceptances;
    if (!offered) {
      return UNAVAILABLE;
    }
    try {
      await firstValueFrom(this.server.accept(offered, { secret, password }));
    } catch (refusal) {
      return refusalOf(refusal);
    }
    await this.session.load();
    if (this.session.isAuthenticated()) {
      await this.home.load();
    }
    await this.router.navigateByUrl(this.session.isAuthenticated() ? OVERVIEW : SIGN_IN);
    return undefined;
  }
}

function refusalOf(refusal: unknown): JoinRefusal {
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
