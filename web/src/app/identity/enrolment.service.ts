import { computed, inject, Injectable } from '@angular/core';
import { components } from '@contract';
import { Session } from '@core/session/session';
import { PASSKEYS } from '@core/passkeys/passkeys';
import { PASSKEY_SILENT, SecondStep, Step } from './second-step.service';

type Affordance = components['schemas']['Affordance'];
type EnrolledSessionView = components['schemas']['EnrolledSessionView'];
type PasskeyRegistrationView = components['schemas']['PasskeyRegistrationView'];
type PendingSessionView = components['schemas']['PendingSessionView'];
type SecondFactorEnrolmentDueView = components['schemas']['SecondFactorEnrolmentDueView'];
type TotpEnrolmentView = components['schemas']['TotpEnrolmentView'];

function isEnrolmentDue(view: PendingSessionView): view is SecondFactorEnrolmentDueView {
  return 'enrolTotp' in view.affordances;
}

/** Enrols the second factor the install requires, which completes the pending session. */
@Injectable()
export class Enrolment {
  private readonly session = inject(Session);
  private readonly secondStep = inject(SecondStep);
  private readonly passkeys = inject(PASSKEYS);

  /** An enrolment the install requires, as the server describes it. */
  readonly due = computed(() => {
    const state = this.session.state();
    return state.status === 'pending' && isEnrolmentDue(state.view) ? state.view : undefined;
  });

  /** Begins a TOTP factor: its secret, shown this once, awaiting a first code. */
  beginTotp(offered: Affordance): Promise<Step<TotpEnrolmentView>> {
    return this.secondStep.take<TotpEnrolmentView>(offered);
  }

  /** Confirms the factor with its first code: the session, and the recovery codes issued with it. */
  confirmTotp(confirm: Affordance, code: string): Promise<Step<EnrolledSessionView>> {
    return this.secondStep.take<EnrolledSessionView>(confirm, { code });
  }

  /** Registers the passkey the browser creates for the registration the server offered. */
  async enrolPasskey(offered: Affordance): Promise<Step<EnrolledSessionView>> {
    const registration = await this.secondStep.take<PasskeyRegistrationView>(offered);
    if ('refusal' in registration) {
      return registration;
    }
    let credential: object;
    try {
      credential = await this.passkeys.create(registration.answer.options);
    } catch {
      return { refusal: PASSKEY_SILENT };
    }
    return this.secondStep.take<EnrolledSessionView>(registration.answer.finish, credential);
  }

  /** Signs in as the enrolment completed, keeping none of its recovery codes. */
  continue(enrolled: EnrolledSessionView, returnTo: string | undefined): Promise<void> {
    const { principal, affordances } = enrolled;
    return this.secondStep.complete({ principal, affordances }, returnTo);
  }

  signOut(): Promise<void> {
    return this.secondStep.signOut();
  }
}
