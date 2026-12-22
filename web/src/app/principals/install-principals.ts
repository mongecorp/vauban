import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { Change, FreshProof, Send, Sent } from '@core/fresh-proof/fresh-proof';
import { firstValueFrom } from 'rxjs';
import { PrincipalsService } from './principals.service';

type Affordance = components['schemas']['Affordance'];
type InvitationView = components['schemas']['InvitationView'];
type InvitationsView = components['schemas']['InvitationsView'];
type IssuedInvitationView = components['schemas']['IssuedInvitationView'];
type IssuedResetLinkView = components['schemas']['IssuedResetLinkView'];
type PrincipalView = components['schemas']['PrincipalView'];
type PrincipalsView = components['schemas']['PrincipalsView'];
type Problem = components['schemas']['Problem'];
type ResetLinkView = components['schemas']['ResetLinkView'];
type ResetLinksView = components['schemas']['ResetLinksView'];
type SecondFactorPolicyView = components['schemas']['SecondFactorPolicyView'];
type SignUpRequestView = components['schemas']['SignUpRequestView'];
type SignUpRequestsView = components['schemas']['SignUpRequestsView'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`This is unavailable for now. Try again in a moment.`,
  status: 503,
};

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
  readonly signUp = signal<SignUpRequestsView | undefined>(undefined);
  readonly policy = signal<SecondFactorPolicyView | undefined>(undefined);
  readonly principals = signal<PrincipalView[] | undefined>(undefined);
  readonly nextPrincipals = signal<Affordance | undefined>(undefined);
  /** The principal whose second factors were just reset. */
  readonly reset = signal<string | undefined>(undefined);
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

  async resetFactors(principal: PrincipalView): Promise<Problem | undefined> {
    const offered = principal.affordances.resetFactors;
    if (!offered) {
      return undefined;
    }
    const reset = await this.change(offered, `To reset the second factors of ${principal.name}.`);
    if ('answer' in reset) {
      this.reset.set(principal.name);
    }
    return 'problem' in reset ? reset.problem : undefined;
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
    const page = await this.send<PrincipalsView>(offered);
    if ('problem' in page) {
      this.refusal.set(page.problem);
      return;
    }
    this.principals.set(page.answer.principals);
    this.nextPrincipals.set(page.answer.next ?? undefined);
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
