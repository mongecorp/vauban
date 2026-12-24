import { HttpErrorResponse } from '@angular/common/http';
import { inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { Change, FreshProof, Send, Sent } from '@core/fresh-proof/fresh-proof';
import { PASSKEYS } from '@core/passkeys/passkeys';
import { Session } from '@core/session/session';
import { firstValueFrom } from 'rxjs';
import { SecondFactorsService } from './second-factors.service';

type Affordance = components['schemas']['Affordance'];
type ConfirmedTotpView = components['schemas']['ConfirmedTotpView'];
type EnrolledPasskeyView = components['schemas']['EnrolledPasskeyView'];
type IssuedRecoveryCodesView = components['schemas']['IssuedRecoveryCodesView'];
type PasskeyRegistrationView = components['schemas']['PasskeyRegistrationView'];
type PasskeyView = components['schemas']['PasskeyView'];
type Problem = components['schemas']['Problem'];
type SecondFactorsView = components['schemas']['SecondFactorsView'];
type TotpEnrolmentView = components['schemas']['TotpEnrolmentView'];
type TotpFactorView = components['schemas']['TotpFactorView'];

export type Factor = TotpFactorView | PasskeyView;

/** What asking to add a factor came to: refused, put off by a proof not given, or added. */
export type Enrolment =
  | { readonly problem: Problem }
  | { readonly isCancelled: true }
  | { readonly isWithRecoveryCodes: boolean };

/** Recovery codes just issued: with a first factor, or anew as asked. */
export interface ShownRecoveryCodes {
  readonly codes: string[];
  readonly isWithFirstFactor: boolean;
}

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`Your second factors are unavailable for now. Try again in a moment.`,
  status: 503,
};

const PASSKEY_SILENT: Problem = {
  type: 'about:blank',
  detail: $localize`The passkey did not answer. Try again.`,
  status: 0,
};

/** The caller's own second factors, changed only as the server offers. */
@Injectable()
export class OwnFactors {
  private readonly server = inject(SecondFactorsService);
  private readonly session = inject(Session);
  private readonly passkeys = inject(PASSKEYS);

  readonly proof = inject(FreshProof);

  readonly factors = signal<SecondFactorsView | undefined>(undefined);
  /** Why the server shows no factors, such as a provider keeping them. */
  readonly refusal = signal<Problem | undefined>(undefined);

  /** The recovery codes issued since the page opened, which leaving it loses. */
  readonly shownCodes = signal<ShownRecoveryCodes | undefined>(undefined);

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
    return this.change<TotpEnrolmentView>(offered, $localize`To add an authenticator app.`);
  }

  /** Enrols the awaiting factor with its first code, then names it. */
  async confirmTotp(enrolment: TotpEnrolmentView, code: string, name: string): Promise<Enrolment> {
    const confirmed = await this.send<ConfirmedTotpView | null>(enrolment.confirm, { code });
    if ('problem' in confirmed) {
      return confirmed;
    }
    return this.enrolled(enrolment.id, name, confirmed.answer?.recoveryCodes);
  }

  /** Registers the passkey the browser creates for the registration offered, then names it. */
  async enrolPasskey(offered: Affordance, name: string): Promise<Enrolment> {
    const registration = await this.change<PasskeyRegistrationView>(
      offered,
      $localize`To add a passkey.`,
    );
    if (!('answer' in registration)) {
      return registration;
    }
    let credential: object;
    try {
      credential = await this.passkeys.create(registration.answer.options);
    } catch {
      return { problem: PASSKEY_SILENT };
    }
    const finished = await this.send<EnrolledPasskeyView>(registration.answer.finish, credential);
    if ('problem' in finished) {
      return finished;
    }
    return this.enrolled(finished.answer.id, name, finished.answer.recoveryCodes);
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
      $localize`To issue new recovery codes.`,
    );
    if ('answer' in issued) {
      this.shownCodes.set({ codes: issued.answer.codes, isWithFirstFactor: false });
      await this.load();
    }
    return issued;
  }

  private showWithFirstFactor(codes: string[] | null | undefined) {
    if (codes) {
      this.shownCodes.set({ codes, isWithFirstFactor: true });
    }
  }

  /** Makes a change as offered, held while the server asks for a fresh proof. */
  private change<T>(offered: Affordance, change: string): Promise<Change<T>> {
    return this.proof.change<T>(this.send, offered, change);
  }

  /** Names the factor just enrolled, then reads the session, whose invitation to enrol may end. */
  /** Shows the recovery codes issued with the factor, if any, then names the factor. */
  private async enrolled(
    id: string,
    name: string,
    codes: string[] | null | undefined,
  ): Promise<Enrolment> {
    this.showWithFirstFactor(codes);
    await this.load();
    const factors = this.factors();
    const factor = [...(factors?.totp ?? []), ...(factors?.passkeys ?? [])].find(
      (enrolled) => enrolled.id === id,
    );
    const problem = factor ? await this.rename(factor, name) : undefined;
    await this.session.load();
    return problem ? { problem } : { isWithRecoveryCodes: !!codes };
  }

  private readonly send: Send = async <T>(offered: Affordance, body?: object): Promise<Sent<T>> => {
    try {
      return { answer: await firstValueFrom(this.server.follow<T>(offered, body)) };
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      return { problem: problem?.detail ? problem : UNAVAILABLE };
    }
  };
}
