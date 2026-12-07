import { HttpErrorResponse } from '@angular/common/http';
import { inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { PASSKEYS } from '@core/passkeys/passkeys';
import { Session } from '@core/session/session';
import { firstValueFrom } from 'rxjs';
import { SecondFactorsService } from './second-factors.service';

type Affordance = components['schemas']['Affordance'];
type EnrolledPasskeyView = components['schemas']['EnrolledPasskeyView'];
type IssuedRecoveryCodesView = components['schemas']['IssuedRecoveryCodesView'];
type PasskeyChallengeView = components['schemas']['PasskeyChallengeView'];
type PasskeyRegistrationView = components['schemas']['PasskeyRegistrationView'];
type PasskeyView = components['schemas']['PasskeyView'];
type Problem = components['schemas']['Problem'];
type ProofRequiredView = components['schemas']['ProofRequiredView'];
type SecondFactorsView = components['schemas']['SecondFactorsView'];
type TotpEnrolmentView = components['schemas']['TotpEnrolmentView'];
type TotpFactorView = components['schemas']['TotpFactorView'];

export type Factor = TotpFactorView | PasskeyView;

/** What the server answered a request: its payload, or the problem it refused it with. */
type Sent<T> = { readonly answer: T } | { readonly problem: Problem };

/** What became of a change: done, refused, or given up while its proof was asked for. */
export type Change<T> = Sent<T> | { readonly isCancelled: true };

/** A change the server holds until the second factor is proven again. */
export interface ProofAsked {
  /** What is being changed, in words. */
  readonly change: string;
  readonly refusal: ProofRequiredView;
}

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: 'Your second factors are unavailable for now. Try again in a moment.',
  status: 503,
};

const PASSKEY_SILENT: Problem = {
  type: 'about:blank',
  detail: 'The passkey did not answer. Try again.',
  status: 0,
};

const PROOF_REQUIRED = 'urn:vauban:problem:second-factor-proof-required';

function isProofRequired(problem: Problem): problem is ProofRequiredView {
  return problem.type === PROOF_REQUIRED && 'affordances' in problem;
}

/** The caller's own second factors, changed only as the server offers. */
@Injectable()
export class OwnFactors {
  private readonly server = inject(SecondFactorsService);
  private readonly session = inject(Session);
  private readonly passkeys = inject(PASSKEYS);

  private held?: { readonly offered: Affordance; settle(change: Change<unknown>): void };

  readonly factors = signal<SecondFactorsView | undefined>(undefined);
  /** Why the server shows no factors, such as a provider keeping them. */
  readonly refusal = signal<Problem | undefined>(undefined);
  readonly proofAsked = signal<ProofAsked | undefined>(undefined);
  readonly proofRefusal = signal<string | undefined>(undefined);

  /** Reads the factors through the affordance the session offers. */
  async load(): Promise<void> {
    const state = this.session.state();
    if (state.status !== 'authenticated') {
      return;
    }
    const read = await this.send<SecondFactorsView>(state.view.affordances.secondFactors);
    if ('problem' in read) {
      this.refusal.set(read.problem);
      return;
    }
    this.refusal.set(undefined);
    this.factors.set(read.answer);
  }

  beginTotp(offered: Affordance): Promise<Change<TotpEnrolmentView>> {
    return this.change<TotpEnrolmentView>(offered, 'To add an authenticator app.');
  }

  /** Enrols the awaiting factor with its first code, then names it. */
  async confirmTotp(
    enrolment: TotpEnrolmentView,
    code: string,
    name: string,
  ): Promise<Problem | undefined> {
    const confirmed = await this.send(enrolment.confirm, { code });
    if ('problem' in confirmed) {
      return confirmed.problem;
    }
    return this.enrolled(enrolment.id, name);
  }

  /** Registers the passkey the browser creates for the registration offered, then names it. */
  async enrolPasskey(offered: Affordance, name: string): Promise<Problem | undefined> {
    const registration = await this.change<PasskeyRegistrationView>(offered, 'To add a passkey.');
    if (!('answer' in registration)) {
      return 'problem' in registration ? registration.problem : undefined;
    }
    let credential: object;
    try {
      credential = await this.passkeys.create(registration.answer.options);
    } catch {
      return PASSKEY_SILENT;
    }
    const finished = await this.send<EnrolledPasskeyView>(registration.answer.finish, credential);
    if ('problem' in finished) {
      return finished.problem;
    }
    return this.enrolled(finished.answer.id, name);
  }

  async rename(factor: Factor, name: string): Promise<Problem | undefined> {
    const renamed = await this.send(factor.rename, { name });
    if ('problem' in renamed) {
      return renamed.problem;
    }
    await this.load();
    return undefined;
  }

  async remove(factor: Factor, change: string): Promise<Problem | undefined> {
    const removed = await this.change(factor.remove, change);
    if ('problem' in removed) {
      return removed.problem;
    }
    if ('answer' in removed) {
      await this.load();
    }
    return undefined;
  }

  async issueRecoveryCodes(offered: Affordance): Promise<Change<IssuedRecoveryCodesView>> {
    const issued = await this.change<IssuedRecoveryCodesView>(
      offered,
      'To issue new recovery codes.',
    );
    if ('answer' in issued) {
      await this.load();
    }
    return issued;
  }

  /** Proves the second factor with a code, then sends the change held again. */
  async proveWithCode(code: string): Promise<void> {
    const offered = this.proofAsked()?.refusal.affordances.proveWithTotp;
    const held = this.held;
    if (!offered || !held) {
      return;
    }
    const proven = await this.send(offered, { code });
    if ('problem' in proven) {
      this.proofRefusal.set(proven.problem.detail);
      return;
    }
    this.settleOrRefuse(await this.send(held.offered));
  }

  /** Proves the second factor with the browser's passkey, then sends the change held again. */
  async proveWithPasskey(): Promise<void> {
    const offered = this.proofAsked()?.refusal.affordances.proveWithPasskey;
    const held = this.held;
    if (!offered || !held) {
      return;
    }
    const challenge = await this.send<PasskeyChallengeView>(offered);
    if ('problem' in challenge) {
      this.proofRefusal.set(challenge.problem.detail);
      return;
    }
    let assertion: object;
    try {
      assertion = await this.passkeys.get(challenge.answer.options);
    } catch {
      this.proofRefusal.set(PASSKEY_SILENT.detail);
      return;
    }
    const proven = await this.send(challenge.answer.verify, assertion);
    if ('problem' in proven) {
      this.proofRefusal.set(proven.problem.detail);
      return;
    }
    this.settleOrRefuse(await this.send(held.offered));
  }

  cancelProof(): void {
    this.settle({ isCancelled: true });
  }

  /** Makes a change as offered, holding it while the server asks for a fresh proof. */
  private async change<T>(offered: Affordance, change: string): Promise<Change<T>> {
    const sent = await this.send<T>(offered);
    if ('answer' in sent || !isProofRequired(sent.problem)) {
      return sent;
    }
    this.proofRefusal.set(undefined);
    this.proofAsked.set({ change, refusal: sent.problem });
    return new Promise((settle) => {
      this.held = { offered, settle: settle as (change: Change<unknown>) => void };
    });
  }

  /** Names the factor just enrolled, then reads the session, whose invitation to enrol may end. */
  private async enrolled(id: string, name: string): Promise<Problem | undefined> {
    await this.load();
    const factors = this.factors();
    const factor = [...(factors?.totp ?? []), ...(factors?.passkeys ?? [])].find(
      (enrolled) => enrolled.id === id,
    );
    const problem = factor ? await this.rename(factor, name) : undefined;
    await this.session.load();
    return problem;
  }

  private settleOrRefuse(sent: Sent<unknown>): void {
    if ('problem' in sent && isProofRequired(sent.problem)) {
      this.proofRefusal.set(sent.problem.detail);
      return;
    }
    this.settle(sent);
  }

  private settle(change: Change<unknown>): void {
    const held = this.held;
    this.held = undefined;
    this.proofAsked.set(undefined);
    held?.settle(change);
  }

  private async send<T>(offered: Affordance, body?: object): Promise<Sent<T>> {
    try {
      return { answer: await firstValueFrom(this.server.follow<T>(offered, body)) };
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      return { problem: problem?.detail ? problem : UNAVAILABLE };
    }
  }
}
