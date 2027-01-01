import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { Change, FreshProof, Sent } from '@core/fresh-proof/fresh-proof';
import { firstValueFrom } from 'rxjs';
import { PrincipalsService } from './principals.service';

type Affordance = components['schemas']['Affordance'];
type HeldAccessView = components['schemas']['HeldAccessView'];
type InvitationView = components['schemas']['InvitationView'];
type InvitationsView = components['schemas']['InvitationsView'];
type IssuedInvitationView = components['schemas']['IssuedInvitationView'];
type IssuedResetLinkView = components['schemas']['IssuedResetLinkView'];
type PrincipalView = components['schemas']['PrincipalView'];
type PrincipalsView = components['schemas']['PrincipalsView'];
type Problem = components['schemas']['Problem'];
type ResetLinkView = components['schemas']['ResetLinkView'];
type ResetLinksView = components['schemas']['ResetLinksView'];
type RestoredAccessView = components['schemas']['RestoredAccessView'];
type SecondFactorPolicyView = components['schemas']['SecondFactorPolicyView'];
type SignUpRequestView = components['schemas']['SignUpRequestView'];
type SignUpRequestsView = components['schemas']['SignUpRequestsView'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`This is unavailable for now. Try again in a moment.`,
  status: 503,
};

/** A person whose access is about to end or be restored, and what it holds. */
export interface AccessAtStake {
  readonly principal: PrincipalView;
  readonly held: HeldAccessView;
}

/** A person whose access just ended or was just restored. */
export interface AccessChanged {
  readonly name: string;
  readonly hasEnded: boolean;
}

/** Who joins the install and how they sign in, changed only as the server offers. */
@Injectable()
export class InstallPrincipals {
  private readonly server = inject(PrincipalsService);
  private readonly home = inject(ApiHome);
  readonly proof = inject(FreshProof);

  readonly invitations = signal<InvitationsView | undefined>(undefined);
  /** The invitation just issued, with its link: held here only, shown once. */
  readonly issued = signal<IssuedInvitationView | undefined>(undefined);
  readonly resetLinks = signal<ResetLinksView | undefined>(undefined);
  /** The reset link just issued: held here only, shown once. */
  readonly issuedReset = signal<IssuedResetLinkView | undefined>(undefined);
  /** Whether that link restores its person's access, which left their tokens revoked. */
  readonly isRestoringLink = signal(false);
  readonly signUp = signal<SignUpRequestsView | undefined>(undefined);
  readonly policy = signal<SecondFactorPolicyView | undefined>(undefined);
  readonly principals = signal<PrincipalView[] | undefined>(undefined);
  readonly nextPrincipals = signal<Affordance | undefined>(undefined);
  /** The principal whose second factors are about to be reset. */
  readonly factorsAtStake = signal<PrincipalView | undefined>(undefined);
  /** The principal whose second factors were just reset. */
  readonly reset = signal<string | undefined>(undefined);
  readonly accessAtStake = signal<AccessAtStake | undefined>(undefined);
  readonly accessChanged = signal<AccessChanged | undefined>(undefined);
  /** Whether only the people whose access has ended are listed. */
  readonly isEndedOnly = signal(false);
  /** Why a read was refused, such as the caller not administering the install. */
  readonly refusal = signal<Problem | undefined>(undefined);

  readonly isOffered = computed(() => {
    const offered = this.home.affordances();
    return (
      !!(
        offered.invitations ||
        offered.passwordResets ||
        offered.signUpRequests ||
        offered.secondFactorPolicy ||
        offered.principals
      ) || this.home.isUnreadable()
    );
  });

  async load(): Promise<void> {
    if (this.home.isUnreadable()) {
      this.refusal.set(UNAVAILABLE);
      return;
    }
    const offered = this.home.affordances();
    await Promise.all([
      this.read(offered.invitations, this.invitations),
      this.read(offered.passwordResets, this.resetLinks),
      this.read(offered.signUpRequests, this.signUp),
      this.read(offered.secondFactorPolicy, this.policy),
      this.readPrincipals(offered.principals),
    ]);
  }

  async invite(name: string): Promise<Problem | undefined> {
    const offered = this.invitations()?.invite;
    if (!offered) {
      return undefined;
    }
    const issued = await this.change<IssuedInvitationView>(offered, `To invite ${name}.`, { name });
    if ('answer' in issued) {
      this.issued.set(issued.answer);
      await this.read(this.home.affordances().invitations, this.invitations);
    }
    return 'problem' in issued ? issued.problem : undefined;
  }

  withdraw(invitation: InvitationView): Promise<Problem | undefined> {
    return this.changeThenRead(
      invitation.withdraw,
      `To withdraw the invitation for ${invitation.name}.`,
      () => this.read(this.home.affordances().invitations, this.invitations),
    );
  }

  async issueResetLink(principal: PrincipalView): Promise<Problem | undefined> {
    const offered = principal.affordances.issueResetLink;
    if (!offered) {
      return undefined;
    }
    const issued = await this.change<IssuedResetLinkView>(
      offered,
      `To issue a password reset link for ${principal.name}.`,
      { name: principal.name },
    );
    if ('answer' in issued) {
      this.isRestoringLink.set(false);
      this.issuedReset.set(issued.answer);
      await this.read(this.home.affordances().passwordResets, this.resetLinks);
    }
    return 'problem' in issued ? issued.problem : undefined;
  }

  withdrawResetLink(link: ResetLinkView): Promise<Problem | undefined> {
    return this.changeThenRead(link.withdraw, `To withdraw the reset link for ${link.name}.`, () =>
      this.read(this.home.affordances().passwordResets, this.resetLinks),
    );
  }

  switchSignUp(signUp: SignUpRequestsView): Promise<Problem | undefined> {
    const isOpen = !signUp.isOpen;
    return this.changeThenRead(
      signUp.switch,
      isOpen ? $localize`To open sign-up.` : $localize`To close sign-up.`,
      () => this.read(this.home.affordances().signUpRequests, this.signUp),
      { isOpen },
    );
  }

  approve(request: SignUpRequestView): Promise<Problem | undefined> {
    return this.changeThenRead(request.approve, `To approve ${request.name}.`, () =>
      this.read(this.home.affordances().signUpRequests, this.signUp),
    );
  }

  decline(request: SignUpRequestView): Promise<Problem | undefined> {
    return this.changeThenRead(request.decline, `To decline ${request.name}.`, () =>
      this.read(this.home.affordances().signUpRequests, this.signUp),
    );
  }

  changePolicy(policy: SecondFactorPolicyView, isRequired: boolean): Promise<Problem | undefined> {
    return this.changeThenRead(
      policy.change,
      isRequired
        ? $localize`To require a second factor of everyone.`
        : $localize`To leave second factors to each.`,
      () => this.read(this.home.affordances().secondFactorPolicy, this.policy),
      { isRequired },
    );
  }

  /** Resets the second factors being considered, as the server offered. */
  async resetFactors(): Promise<Problem | undefined> {
    const principal = this.factorsAtStake();
    this.factorsAtStake.set(undefined);
    this.reset.set(undefined);
    const offered = principal?.affordances.resetFactors;
    if (!principal || !offered) {
      return undefined;
    }
    const reset = await this.change(offered, `To reset the second factors of ${principal.name}.`);
    if ('answer' in reset) {
      this.reset.set(principal.name);
    }
    return 'problem' in reset ? reset.problem : undefined;
  }

  /** Lists only the people whose access has ended, or everyone again. */
  async narrowToEnded(isEndedOnly: boolean): Promise<void> {
    this.isEndedOnly.set(isEndedOnly);
    await this.readPrincipals(this.home.affordances().principals);
  }

  /** Reads what a person's access holds, before asking whether to end or restore it. */
  async considerAccess(principal: PrincipalView): Promise<Problem | undefined> {
    const offered = principal.affordances.heldAccess;
    if (!offered) {
      return undefined;
    }
    const read = await this.send<HeldAccessView>(offered);
    if ('problem' in read) {
      return read.problem;
    }
    this.accessAtStake.set({ principal, held: read.answer });
    return undefined;
  }

  leaveAccess(): void {
    this.accessAtStake.set(undefined);
  }

  /** Ends the access being considered, or restores it, as the server offered. */
  async changeAccess(): Promise<Problem | undefined> {
    const principal = this.accessAtStake()?.principal;
    this.leaveAccess();
    this.accessChanged.set(undefined);
    const { endAccess, restoreAccess } = principal?.affordances ?? {};
    const offered = endAccess ?? restoreAccess;
    if (!principal || !offered) {
      return undefined;
    }
    const { name } = principal;
    const changed = await this.change<RestoredAccessView | null>(
      offered,
      endAccess
        ? $localize`To end ${name}:name:’s access.`
        : $localize`To restore ${name}:name:’s access.`,
    );
    if ('problem' in changed) {
      return changed.problem;
    }
    if ('answer' in changed) {
      this.showRestoringLink(name, changed.answer?.resetLink ?? undefined);
      this.accessChanged.set({ name, hasEnded: !!endAccess });
      await Promise.all([
        this.rereadPrincipals(),
        this.read(this.home.affordances().passwordResets, this.resetLinks),
      ]);
    }
    return undefined;
  }

  /** Shows the link restoring `name`'s access, or drops the one their ended access stopped. */
  private showRestoringLink(name: string, link: IssuedResetLinkView | undefined): void {
    if (link || this.issuedReset()?.name === name) {
      this.isRestoringLink.set(!!link);
      this.issuedReset.set(link);
    }
  }

  async morePrincipals(): Promise<void> {
    const next = this.nextPrincipals();
    if (!next) {
      return;
    }
    const page = await this.send<PrincipalsView>(next);
    if ('problem' in page) {
      this.refusal.set(page.problem);
      return;
    }
    this.principals.update((held) => [...(held ?? []), ...page.answer.principals]);
    this.nextPrincipals.set(page.answer.next ?? undefined);
  }

  private async readPrincipals(offered: Affordance | null | undefined): Promise<void> {
    if (!offered) {
      return;
    }
    const page = await this.send<PrincipalsView>(
      offered,
      undefined,
      this.isEndedOnly() ? { accessEnded: 'true' } : undefined,
    );
    if ('problem' in page) {
      this.refusal.set(page.problem);
      return;
    }
    this.principals.set(page.answer.principals);
    this.nextPrincipals.set(page.answer.next ?? undefined);
  }

  /** Reads the principals again, as many pages as were on screen. */
  private async rereadPrincipals(): Promise<void> {
    const shown = this.principals()?.length ?? 0;
    await this.readPrincipals(this.home.affordances().principals);
    while (this.nextPrincipals() && !this.refusal() && (this.principals()?.length ?? 0) < shown) {
      await this.morePrincipals();
    }
  }

  private async read<T>(
    offered: Affordance | null | undefined,
    into: { set(value: T): void },
  ): Promise<void> {
    if (!offered) {
      return;
    }
    const read = await this.send<T>(offered);
    if ('problem' in read) {
      this.refusal.set(read.problem);
      return;
    }
    into.set(read.answer);
  }

  private async changeThenRead(
    offered: Affordance,
    change: string,
    reread: () => Promise<void>,
    body?: object,
  ): Promise<Problem | undefined> {
    const changed = await this.change(offered, change, body);
    if ('answer' in changed) {
      await reread();
    }
    return 'problem' in changed ? changed.problem : undefined;
  }

  private change<T>(offered: Affordance, change: string, body?: object): Promise<Change<T>> {
    return this.proof.change<T>(this.send, offered, change, body);
  }

  private readonly send = async <T>(
    offered: Affordance,
    body?: object,
    params?: Record<string, string>,
  ): Promise<Sent<T>> => {
    try {
      return { answer: await firstValueFrom(this.server.follow<T>(offered, body, params)) };
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      return { problem: problem?.detail ? problem : UNAVAILABLE };
    }
  };
}
