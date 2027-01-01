import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { Router } from '@angular/router';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { applicationPath } from '@core/session/return-url';
import { Session } from '@core/session/session';
import { SessionService } from '@core/session/session.service';
import { firstValueFrom } from 'rxjs';
import { PASSKEYS } from '@core/passkeys/passkeys';

type Affordance = components['schemas']['Affordance'];
type PasskeyChallengeView = components['schemas']['PasskeyChallengeView'];
type PendingSessionView = components['schemas']['PendingSessionView'];
type Problem = components['schemas']['Problem'];
type SecondFactorDueView = components['schemas']['SecondFactorDueView'];
type SessionView = components['schemas']['SessionView'];

const UNAVAILABLE = $localize`Signing in is unavailable for now. Try again in a moment.`;

export const PASSKEY_SILENT = $localize`The passkey did not answer. Try again, or use another way to sign in.`;

const PASSKEY_UNPROVEN = $localize`The passkey did not answer. It works only at the address where it was added. Try again, use another way to sign in, or ask an administrator to reset your second factors.`;

const OVERVIEW = '/supply';

/** The answers after which the server may have ended the pending session. */
const MAY_END_THE_PENDING_SESSION = [401, 429];

/** What the server answered a step: its payload, or why it refused, in words. */
export type Step<T> = { readonly answer: T } | { readonly refusal: string };

function isSecondFactorDue(view: PendingSessionView): view is SecondFactorDueView {
  return 'useRecoveryCode' in view.affordances;
}

/** Completes a pending session as the server offers, then returns where the person was. */
@Injectable()
export class SecondStep {
  private readonly session = inject(Session);
  private readonly home = inject(ApiHome);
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
  async prove(
    offered: Affordance,
    proof: object,
    returnTo: string | undefined,
  ): Promise<string | undefined> {
    const step = await this.take<SessionView>(offered, proof);
    if ('refusal' in step) {
      return step.refusal;
    }
    await this.complete(step.answer, returnTo);
    return undefined;
  }

  /** Answers the challenge the server offered with the browser's passkey. */
  async proveWithPasskey(
    offered: Affordance,
    returnTo: string | undefined,
  ): Promise<string | undefined> {
    const challenge = await this.take<PasskeyChallengeView>(offered);
    if ('refusal' in challenge) {
      return challenge.refusal;
    }
    let assertion: object;
    try {
      assertion = await this.passkeys.get(challenge.answer.options);
    } catch {
      return PASSKEY_UNPROVEN;
    }
    return this.prove(challenge.answer.verify, assertion, returnTo);
  }

  /** Takes a step the pending session offered; a refusal re-reads the session it may have ended. */
  async take<T>(offered: Affordance, body?: object): Promise<Step<T>> {
    try {
      return { answer: await firstValueFrom(this.server.follow<T>(offered, body)) };
    } catch (refusal) {
      return { refusal: await this.refused(refusal) };
    }
  }

  /** Holds the session the server completed, and returns where the person was going. */
  async complete(view: SessionView, returnTo: string | undefined): Promise<void> {
    this.session.completed(view);
    await this.home.load();
    await this.router.navigateByUrl(applicationPath(returnTo) ?? OVERVIEW);
  }

  signOut(): Promise<void> {
    return this.session.signOut();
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
