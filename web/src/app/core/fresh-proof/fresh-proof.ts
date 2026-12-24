import { Injectable, inject, signal } from '@angular/core';
import { components } from '@contract';
import { PASSKEYS } from '@core/passkeys/passkeys';

type Affordance = components['schemas']['Affordance'];
type PasskeyChallengeView = components['schemas']['PasskeyChallengeView'];
type Problem = components['schemas']['Problem'];
type ProofRequiredView = components['schemas']['ProofRequiredView'];

/** What the server answered a request: its payload, or the problem it refused it with. */
export type Sent<T> = { readonly answer: T } | { readonly problem: Problem };

/** What became of a change: done, refused, or given up while its proof was asked for. */
export type Change<T> = Sent<T> | { readonly isCancelled: true };

/** How a screen sends a request it was offered. */
export type Send = <T>(offered: Affordance, body?: object) => Promise<Sent<T>>;

/** How a proof is given: typed, as a code or a password, or by a passkey. */
export type Proving = 'typed' | 'passkey';

/** A change the server holds until the second factor is proven again. */
export interface ProofAsked {
  /** What is being changed, in words. */
  readonly change: string;
  readonly refusal: ProofRequiredView;
}

const PASSKEY_SILENT = $localize`The passkey did not answer. Try again.`;

const PROOF_REQUIRED = 'urn:vauban:problem:second-factor-proof-required';

function isProofRequired(problem: Problem): problem is ProofRequiredView {
  return problem.type === PROOF_REQUIRED && 'affordances' in problem;
}

interface Held {
  readonly send: Send;
  readonly offered: Affordance;
  readonly body?: object;
  settle(change: Change<unknown>): void;
}

/** A change made as offered, held while the server asks the second factor to be proven again. */
@Injectable()
export class FreshProof {
  private readonly passkeys = inject(PASSKEYS);

  private held?: Held;

  readonly asked = signal<ProofAsked | undefined>(undefined);
  /** Why the last proof was refused. */
  readonly refusal = signal<string | undefined>(undefined);
  /** The proof on its way, while no other is sent. */
  readonly proving = signal<Proving | undefined>(undefined);

  async change<T>(
    send: Send,
    offered: Affordance,
    change: string,
    body?: object,
  ): Promise<Change<T>> {
    const sent = await send<T>(offered, body);
    if ('answer' in sent || !isProofRequired(sent.problem)) {
      return sent;
    }
    this.refusal.set(undefined);
    this.asked.set({ change, refusal: sent.problem });
    return new Promise((settle) => {
      this.held = { send, offered, body, settle: settle as Held['settle'] };
    });
  }

  /** Proves the second factor with a code, then sends the change held again. */
  proveWithCode(code: string): Promise<void> {
    return this.proveOnce('typed', () =>
      this.proveThenResend(this.asked()?.refusal.affordances.proveWithTotp, { code }),
    );
  }

  /** Proves the session of a principal holding no second factor by its password. */
  proveWithPassword(password: string): Promise<void> {
    return this.proveOnce('typed', () =>
      this.proveThenResend(this.asked()?.refusal.affordances.proveWithPassword, { password }),
    );
  }

  /** Proves the second factor with the browser's passkey, then sends the change held again. */
  proveWithPasskey(): Promise<void> {
    return this.proveOnce('passkey', () => this.answerThenResend());
  }

  private async answerThenResend(): Promise<void> {
    const offered = this.asked()?.refusal.affordances.proveWithPasskey;
    const held = this.held;
    if (!offered || !held) {
      return;
    }
    const challenge = await held.send<PasskeyChallengeView>(offered);
    if ('problem' in challenge) {
      this.refusal.set(challenge.problem.detail);
      return;
    }
    let assertion: object;
    try {
      assertion = await this.passkeys.get(challenge.answer.options);
    } catch {
      this.refusal.set(PASSKEY_SILENT);
      return;
    }
    const proven = await held.send(challenge.answer.verify, assertion);
    if ('problem' in proven) {
      this.refusal.set(proven.problem.detail);
      return;
    }
    this.settleOrRefuse(await held.send(held.offered, held.body));
  }

  cancel(): void {
    this.settle({ isCancelled: true });
  }

  private async proveOnce(proving: Proving, prove: () => Promise<void>): Promise<void> {
    if (this.proving()) {
      return;
    }
    this.proving.set(proving);
    try {
      await prove();
    } finally {
      this.proving.set(undefined);
    }
  }

  private async proveThenResend(offered: Affordance | null | undefined, proof: object) {
    const held = this.held;
    if (!offered || !held) {
      return;
    }
    const proven = await held.send(offered, proof);
    if ('problem' in proven) {
      this.refusal.set(proven.problem.detail);
      return;
    }
    this.settleOrRefuse(await held.send(held.offered, held.body));
  }

  private settleOrRefuse(sent: Sent<unknown>): void {
    if ('problem' in sent && isProofRequired(sent.problem)) {
      this.refusal.set(sent.problem.detail);
      return;
    }
    this.settle(sent);
  }

  private settle(change: Change<unknown>): void {
    const held = this.held;
    this.held = undefined;
    this.asked.set(undefined);
    held?.settle(change);
  }
}
