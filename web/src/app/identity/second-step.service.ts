import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { Router } from '@angular/router';
import { components } from '@contract';
import { applicationPath } from '@core/session/return-url';
import { Session } from '@core/session/session';
import { SessionService } from '@core/session/session.service';
import { firstValueFrom, Observable } from 'rxjs';
import { PASSKEYS } from './passkeys';

type Affordance = components['schemas']['Affordance'];
type PasskeyChallengeView = components['schemas']['PasskeyChallengeView'];
type PendingSessionView = components['schemas']['PendingSessionView'];
type Problem = components['schemas']['Problem'];
type SecondFactorDueView = components['schemas']['SecondFactorDueView'];
type SessionView = components['schemas']['SessionView'];

const UNAVAILABLE = 'Signing in is unavailable for now. Try again in a moment.';

const PASSKEY_SILENT = 'The passkey did not answer. Try again, or use another way to sign in.';

const OVERVIEW = '/supply';

/** The answers after which the server may have ended the pending session. */
const MAY_END_THE_PENDING_SESSION = [401, 429];

function isSecondFactorDue(view: PendingSessionView): view is SecondFactorDueView {
  return 'useRecoveryCode' in view.affordances;
}

/** Completes a pending session as the server offers, then returns where the person was. */
@Injectable()
export class SecondStep {
  private readonly session = inject(Session);
  private readonly server = inject(SessionService);
  private readonly router = inject(Router);
  private readonly passkeys = inject(PASSKEYS);

  private readonly pending = computed(() => {
    const state = this.session.state();
    return state.status === 'pending' ? state.view : undefined;
  });

  /** A second factor to prove, as the server describes it. */
  readonly due = computed(() => {
    const pending = this.pending();
    return pending && isSecondFactorDue(pending) ? pending : undefined;
  });

  /** Why the pending session ended under a step, once it has. */
  readonly ended = signal<string | undefined>(undefined);

  /** Proves the second factor as offered; a refusal answers why, in the server's words. */
  prove(
    offered: Affordance,
    proof: object,
    returnTo: string | undefined,
  ): Promise<string | undefined> {
    return this.completedBy(this.server.follow<SessionView>(offered, proof), returnTo);
  }

  /** Answers the challenge the server offered with the browser's passkey. */
  async proveWithPasskey(
    offered: Affordance,
    returnTo: string | undefined,
  ): Promise<string | undefined> {
    let challenge: PasskeyChallengeView;
    try {
      challenge = await firstValueFrom(this.server.follow<PasskeyChallengeView>(offered));
    } catch (refusal) {
      return this.refused(refusal);
    }
    let assertion: object;
    try {
      assertion = await this.passkeys.get(challenge.options);
    } catch {
      return PASSKEY_SILENT;
    }
    return this.prove(challenge.verify, assertion, returnTo);
  }

  signOut(): Promise<void> {
    return this.session.signOut();
  }

  private async completedBy(
    answer: Observable<SessionView>,
    returnTo: string | undefined,
  ): Promise<string | undefined> {
    let view: SessionView;
    try {
      view = await firstValueFrom(answer);
    } catch (refusal) {
      return this.refused(refusal);
    }
    this.session.completed(view);
    await this.router.navigateByUrl(applicationPath(returnTo) ?? OVERVIEW);
    return undefined;
  }

  private async refused(refusal: unknown): Promise<string> {
    if (!(refusal instanceof HttpErrorResponse)) {
      return UNAVAILABLE;
    }
    const why = (refusal.error as Problem | null)?.detail ?? UNAVAILABLE;
    if (MAY_END_THE_PENDING_SESSION.includes(refusal.status)) {
      await this.session.load();
      if (this.session.state().status !== 'pending') {
        this.ended.set(why);
      }
    }
    return why;
  }
}
