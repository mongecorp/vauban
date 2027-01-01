import {
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  Injector,
  afterNextRender,
  OnInit,
  signal,
  viewChild,
  viewChildren,
  WritableSignal,
} from '@angular/core';
import { DatePipe } from '@angular/common';
import { ActivatedRoute } from '@angular/router';
import { components } from '@contract';
import { FreshProof } from '@core/fresh-proof/fresh-proof';
import { Confirmation } from '@shared/confirmation';
import { keepInAddress } from '@shared/filters-in-address';
import { FreshProofDialog } from '@shared/fresh-proof-dialog';
import { KeepsSecret, ShowsASecret } from '@shared/leave-guard';
import { Refusal } from '@shared/refusal';
import { Snippet } from '@shared/snippet';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmLabelImports } from '@spartan-ng/helm/label';
import { AccessChanged, InstallPrincipals } from './install-principals';
import {
  accessActionSaid,
  accessChangedSaid,
  accessQuestion,
  approvedSaid,
  approveSaid,
  approvingGives,
  approvingGivesSaid,
  declinedSaid,
  declineSaid,
  endAccessSaid,
  endingSaid,
  invitationLinkLeavingQuestion,
  invitationLinkSaid,
  issueResetLinkSaid,
  policyChangeSaid,
  policySaid,
  principalKindSaid,
  resetFactorsQuestion,
  resetFactorsSaid,
  resetLinkLeavingQuestion,
  resetLinkSaid,
  resetLinkWithdrawnSaid,
  restoreAccessSaid,
  restoringSaid,
  signUpSaid,
  signUpSwitchSaid,
  withdrawnSaid,
  withdrawResetLinkSaid,
  withdrawSaid,
} from './words';
import { Page } from '@shared/page';

type InvitationView = components['schemas']['InvitationView'];
type PrincipalView = components['schemas']['PrincipalView'];
type Problem = components['schemas']['Problem'];
type ResetLinkView = components['schemas']['ResetLinkView'];
type SignUpRequestView = components['schemas']['SignUpRequestView'];

/** A row a change takes away: where focus goes from it, and what is said of it. */
interface LeftRow {
  readonly refusal: WritableSignal<Problem | undefined>;
  readonly next: () => ElementRef<HTMLElement> | undefined;
  readonly status: WritableSignal<string>;
  readonly said: string;
}

/** A person in the list, and why what was asked for them was refused. */
interface RefusedPrincipal {
  readonly name: string;
  readonly problem: Problem;
}

/** Principals: who joins the install, and how everyone signs in. */
@Component({
  selector: 'vb-principals',
  imports: [
    Page,
    Confirmation,
    DatePipe,
    FreshProofDialog,
    HlmButtonImports,
    HlmInputImports,
    HlmLabelImports,
    KeepsSecret,
    Refusal,
    Snippet,
  ],
  providers: [FreshProof, InstallPrincipals],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage reading class="gap-8">
      <header class="flex flex-col gap-1">
        <h1 class="page-title" i18n>Principals</h1>
        <p class="text-muted-foreground text-sm" i18n>
          Who joins the install, and how everyone signs in.
        </p>
      </header>
      @if (!install.isOffered()) {
        <p class="text-muted-foreground" i18n>There are no principals for you to administer.</p>
      }
      @if (install.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (install.invitations(); as invitations) {
        <section aria-labelledby="invitations" class="flex flex-col gap-3">
          <h2 #invitationsHeading id="invitations" tabindex="-1" class="section-title" i18n>
            Invitations
          </h2>
          <form class="flex flex-wrap items-end gap-3" (submit)="invite($event)">
            <div class="flex flex-col gap-1">
              <label hlmLabel for="invitee" i18n>Name of the person to invite</label>
              <input hlmInput id="invitee" type="text" autocomplete="off" #invitee />
            </div>
            <button hlmBtn type="submit" i18n>Invite</button>
          </form>
          @if (inviteRefusal(); as refusal) {
            <vb-refusal [problem]="refusal" />
          }
          @if (install.issued(); as issued) {
            <div class="flex flex-col gap-2 shown-once p-4" [vbKeepsSecret]="leavingQuestion()">
              <p class="font-medium" i18n>The link for {{ issued.name }} — shown once, here, now</p>
              <vb-snippet
                [text]="issued.link ?? issued.secret"
                [names]="said.invitationLink(issued.name)"
              />
              <p class="text-muted-foreground text-sm" i18n>
                Leaving this page loses it, and the page asks before you leave.
              </p>
            </div>
          }
          <p role="status" class="text-sm" [class.sr-only]="!invitationWithdrawn()">
            {{ invitationWithdrawn() }}
          </p>
          <ul class="ruled divide-y border-b">
            @for (invitation of invitations.invitations; track invitation.name) {
              <li class="flex items-center justify-between gap-3 py-3 text-sm">
                <span>{{ invitation.name }}</span>
                <button
                  #invitationWithdrawal
                  hlmBtn
                  variant="outline"
                  size="sm"
                  type="button"
                  [attr.aria-label]="said.withdraw(invitation.name)"
                  (click)="withdraw(invitation)"
                  i18n
                >
                  Withdraw
                </button>
              </li>
            } @empty {
              <li class="text-muted-foreground py-3 text-sm" i18n>No invitation is pending.</li>
            }
          </ul>
        </section>
      }
      @if (install.resetLinks(); as resetLinks) {
        <section aria-labelledby="password-resets" class="flex flex-col gap-3">
          <h2 #resetsHeading id="password-resets" tabindex="-1" class="section-title" i18n>
            Password resets
          </h2>
          @if (install.issuedReset(); as issued) {
            <div class="flex flex-col gap-2 shown-once p-4" [vbKeepsSecret]="leavingQuestion()">
              <p class="font-medium" i18n>
                The reset link for {{ issued.name }} — shown once, here, now
              </p>
              <vb-snippet
                #resetLink
                [text]="issued.link ?? issued.secret"
                [names]="said.resetLink(issued.name)"
              />
              <p class="text-muted-foreground text-sm" i18n>
                It works once, until
                {{ issued.expiresAt * 1000 | date: 'yyyy-MM-dd HH:mm' : 'UTC' }} UTC. Hand it to
                {{ issued.name }} yourself: Vauban sends no mail. Using it signs
                {{ issued.name }} out everywhere else; their second factors stay.
              </p>
              @if (install.isRestoringLink()) {
                <p class="text-muted-foreground text-sm" i18n>
                  The API tokens they had stay revoked.
                </p>
              } @else {
                <p class="text-muted-foreground text-sm" i18n>
                  Their API tokens keep working. Revoke them if the account may have been misused.
                </p>
              }
            </div>
          }
          @if (resetRefusal(); as refusal) {
            <vb-refusal [problem]="refusal" />
          }
          <p role="status" class="text-sm" [class.sr-only]="!resetLinkWithdrawn()">
            {{ resetLinkWithdrawn() }}
          </p>
          <ul class="ruled divide-y border-b">
            @for (link of resetLinks.resetLinks; track link.name) {
              <li class="flex items-center justify-between gap-3 py-3 text-sm">
                <span>{{ link.name }}</span>
                <button
                  #resetLinkWithdrawal
                  hlmBtn
                  variant="outline"
                  size="sm"
                  type="button"
                  [attr.aria-label]="said.withdrawResetLink(link.name)"
                  (click)="withdrawResetLink(link)"
                  i18n
                >
                  Withdraw
                </button>
              </li>
            } @empty {
              <li class="text-muted-foreground py-3 text-sm" i18n>No reset link is waiting.</li>
            }
          </ul>
        </section>
      }
      @if (install.signUp(); as signUp) {
        <section aria-labelledby="sign-up" class="flex flex-col gap-3">
          <h2 #signUpHeading id="sign-up" tabindex="-1" class="section-title" i18n>Sign-up</h2>
          <div class="flex flex-wrap items-center gap-3">
            <p>{{ said.signUp(signUp.isOpen) }}</p>
            <button
              hlmBtn
              variant="outline"
              size="sm"
              type="button"
              (click)="settle(signUpRefusal, install.switchSignUp(signUp))"
            >
              {{ said.signUpSwitch(signUp.isOpen) }}
            </button>
          </div>
          @if (signUpRefusal(); as refusal) {
            <vb-refusal [problem]="refusal" />
          }
          <p role="status" id="sign-up-answered" class="text-sm">{{ requestAnswered() }}</p>
          <ul class="ruled divide-y border-b">
            @for (request of signUp.requests; track request.name) {
              <li class="flex flex-col gap-2 py-3 text-sm">
                <div class="flex flex-wrap items-center justify-between gap-3">
                  <span class="min-w-0 wrap-anywhere">{{ request.name }}</span>
                  <span class="flex gap-2">
                    <button
                      #approval
                      hlmBtn
                      size="sm"
                      type="button"
                      [attr.aria-label]="said.approve(request.name)"
                      [attr.aria-describedby]="
                        request.granted.length ? 'gives-' + request.name : null
                      "
                      (click)="approve(request)"
                      i18n
                    >
                      Approve
                    </button>
                    <button
                      #declining
                      hlmBtn
                      variant="outline"
                      size="sm"
                      type="button"
                      [attr.aria-label]="said.decline(request.name)"
                      (click)="decline(request)"
                      i18n
                    >
                      Decline
                    </button>
                  </span>
                </div>
                @if (request.granted.length) {
                  @let gives = said.approvingGives(request.granted);
                  <p [id]="'gives-' + request.name" class="wrap-anywhere">
                    {{ said.approvingGivesSaid(request.name, gives.named) }}
                  </p>
                  @if (gives.aside.length) {
                    <details>
                      <summary class="cursor-pointer">
                        @if (gives.named.length) {
                          <ng-container
                            i18n="@@sign-up-request.more-read-only"
                            >{gives.aside.length, plural,
                              other {{{ gives.aside.length }} more repositories, read only}
                            }</ng-container
                          >
                        } @else {
                          <ng-container
                            i18n="@@sign-up-request.read-only"
                            >{gives.aside.length, plural,
                              other {{{ gives.aside.length }} repositories}
                            }</ng-container
                          >
                        }
                      </summary>
                      <ul class="mt-1 flex flex-col gap-1 ps-4">
                        @for (repository of gives.aside; track repository.repository) {
                          <li class="wrap-anywhere">{{ repository.repository }}</li>
                        }
                      </ul>
                    </details>
                  }
                }
              </li>
            } @empty {
              <li class="text-muted-foreground py-3 text-sm" i18n>No request is waiting.</li>
            }
          </ul>
        </section>
      }
      @if (install.policy(); as policy) {
        <section aria-labelledby="second-factor-policy" class="flex flex-col gap-3">
          <h2 id="second-factor-policy" class="section-title" i18n>Second factors</h2>
          <div class="flex flex-wrap items-center gap-3">
            <p>{{ said.policy(policy.isRequired) }}</p>
            <button
              hlmBtn
              variant="outline"
              size="sm"
              type="button"
              (click)="settle(policyRefusal, install.changePolicy(policy, !policy.isRequired))"
            >
              {{ said.policyChange(policy.isRequired) }}
            </button>
          </div>
          @if (policyRefusal(); as refusal) {
            <vb-refusal [problem]="refusal" />
          }
        </section>
      }
      @if (install.principals(); as principals) {
        <section aria-labelledby="everyone" class="flex flex-col gap-3">
          <h2 #everyone id="everyone" tabindex="-1" class="section-title" i18n>Everyone</h2>
          @if (install.accessChanged(); as changed) {
            <p role="status" class="text-sm">
              {{ said.accessChanged(changed.name, changed.hasEnded) }}
            </p>
          }
          <div class="flex flex-col items-start gap-1">
            <label hlmLabel for="access" i18n>Show</label>
            <select hlmInput id="access" class="w-auto" (change)="narrow($event)">
              <option value="" i18n>All</option>
              <option value="ended" [selected]="install.isEndedOnly()" i18n>Access ended</option>
            </select>
          </div>
          <ul class="ruled divide-y border-b">
            @for (principal of principals; track principal.name) {
              <li class="flex flex-wrap items-center gap-3 py-3 text-sm">
                <span class="mr-auto">
                  {{ principal.name }}
                  <span class="text-muted-foreground">
                    {{ said.principalKind(principal.kind) }}
                  </span>
                  @if (principal.accessEnded) {
                    · <strong class="font-medium" i18n>Access ended</strong>
                  }
                </span>
                @if (principal.affordances.issueResetLink) {
                  <button
                    hlmBtn
                    variant="outline"
                    size="sm"
                    type="button"
                    [attr.aria-label]="said.issueResetLink(principal.name)"
                    (click)="issueResetLink(principal)"
                    i18n
                  >
                    Issue a password reset link
                  </button>
                }
                @if (principal.affordances.resetFactors) {
                  <button
                    hlmBtn
                    variant="outline"
                    size="sm"
                    type="button"
                    [attr.aria-label]="said.resetFactors(principal.name)"
                    (click)="install.factorsAtStake.set(principal)"
                    i18n
                  >
                    Reset second factors…
                  </button>
                }
                @if (principal.affordances.endAccess) {
                  <button
                    #access
                    hlmBtn
                    variant="outline"
                    size="sm"
                    type="button"
                    [attr.data-of]="principal.name"
                    [attr.aria-label]="said.endAccess(principal.name)"
                    (click)="settlePrincipal(principal, install.considerAccess(principal))"
                    i18n
                  >
                    End access…
                  </button>
                } @else if (principal.affordances.restoreAccess) {
                  <button
                    #access
                    hlmBtn
                    variant="outline"
                    size="sm"
                    type="button"
                    [attr.data-of]="principal.name"
                    [attr.aria-label]="said.restoreAccess(principal.name)"
                    (click)="settlePrincipal(principal, install.considerAccess(principal))"
                    i18n
                  >
                    Restore access…
                  </button>
                }
                @if (install.reset() === principal.name) {
                  <p role="status" class="basis-full" i18n>
                    The second factors of {{ principal.name }} are reset.
                  </p>
                }
                @if (principalRefusal(); as refused) {
                  @if (refused.name === principal.name) {
                    <vb-refusal class="basis-full" [problem]="refused.problem" />
                  }
                }
              </li>
            } @empty {
              @if (install.isEndedOnly()) {
                <li class="text-muted-foreground py-3 text-sm" i18n>Nobody’s access has ended.</li>
              }
            }
          </ul>
          @if (install.nextPrincipals()) {
            <button hlmBtn variant="ghost" type="button" (click)="install.morePrincipals()" i18n>
              More principals
            </button>
          }
        </section>
      }
      @if (install.accessAtStake(); as atStake) {
        <vb-confirmation
          [question]="said.accessQuestion(atStake.principal.name, atStake.principal.accessEnded)"
          [consequence]="
            atStake.principal.accessEnded
              ? said.restoring(atStake.held.signsInWithAPassword)
              : said.ending(atStake.held)
          "
          [action]="said.accessAction(atStake.principal.accessEnded)"
          [isAsking]="true"
          (confirmed)="changeAccess(atStake.principal)"
          (cancelled)="install.leaveAccess()"
        />
      }
      @if (install.factorsAtStake(); as principal) {
        <vb-confirmation
          [question]="said.resetFactorsQuestion(principal.name)"
          consequence="Their passkeys, authenticator apps and recovery codes stop working, and their sessions end now. Make sure it is really them who asked."
          i18n-consequence
          action="Reset second factors"
          i18n-action
          [isAsking]="true"
          (confirmed)="settlePrincipal(principal, install.resetFactors())"
          (cancelled)="install.factorsAtStake.set(undefined)"
        />
      }
      <vb-fresh-proof-dialog
        [asked]="install.proof.asked()"
        [refusal]="install.proof.refusal()"
        [proving]="install.proof.proving()"
        (code)="install.proof.proveWithCode($event)"
        (password)="install.proof.proveWithPassword($event)"
        (passkey)="install.proof.proveWithPasskey()"
        (cancelled)="install.proof.cancel()"
      />
    </section>
  `,
})
export class Principals implements OnInit, ShowsASecret {
  protected readonly install = inject(InstallPrincipals);

  /** What leaving asks while an invitation or a reset link is on screen. */
  readonly leavingQuestion = computed(() => {
    const reset = this.install.issuedReset();
    if (reset) {
      return resetLinkLeavingQuestion(reset.name);
    }
    const issued = this.install.issued();
    return issued ? invitationLinkLeavingQuestion(issued.name) : undefined;
  });

  protected readonly said = {
    signUp: signUpSaid,
    signUpSwitch: signUpSwitchSaid,
    policy: policySaid,
    policyChange: policyChangeSaid,
    principalKind: principalKindSaid,
    withdraw: withdrawSaid,
    approve: approveSaid,
    approvingGives,
    approvingGivesSaid,
    decline: declineSaid,
    resetFactors: resetFactorsSaid,
    resetFactorsQuestion,
    invitationLink: invitationLinkSaid,
    issueResetLink: issueResetLinkSaid,
    withdrawResetLink: withdrawResetLinkSaid,
    resetLink: resetLinkSaid,
    endAccess: endAccessSaid,
    restoreAccess: restoreAccessSaid,
    accessQuestion,
    accessAction: accessActionSaid,
    ending: endingSaid,
    restoring: restoringSaid,
    accessChanged: accessChangedSaid,
  };

  protected readonly inviteRefusal = signal<Problem | undefined>(undefined);
  protected readonly resetRefusal = signal<Problem | undefined>(undefined);
  protected readonly signUpRefusal = signal<Problem | undefined>(undefined);
  protected readonly invitationWithdrawn = signal('');
  protected readonly resetLinkWithdrawn = signal('');
  protected readonly requestAnswered = signal('');
  protected readonly policyRefusal = signal<Problem | undefined>(undefined);
  protected readonly principalRefusal = signal<RefusedPrincipal | undefined>(undefined);

  private readonly injector = inject(Injector);
  private readonly asked = inject(ActivatedRoute).snapshot.queryParamMap;
  private readonly everyone = viewChild<ElementRef<HTMLElement>>('everyone');
  private readonly accessButtons = viewChildren<ElementRef<HTMLElement>>('access');
  private readonly resetLink = viewChild<Snippet>('resetLink');
  private readonly withdrawButtons = viewChildren<ElementRef<HTMLElement>>('invitationWithdrawal');
  private readonly invitationsHeading = viewChild<ElementRef<HTMLElement>>('invitationsHeading');
  private readonly withdrawResetLinkButtons =
    viewChildren<ElementRef<HTMLElement>>('resetLinkWithdrawal');
  private readonly resetsHeading = viewChild<ElementRef<HTMLElement>>('resetsHeading');
  private readonly approveButtons = viewChildren<ElementRef<HTMLElement>>('approval');
  private readonly declineButtons = viewChildren<ElementRef<HTMLElement>>('declining');
  private readonly signUpHeading = viewChild<ElementRef<HTMLElement>>('signUpHeading');

  constructor() {
    this.install.isEndedOnly.set(this.asked.get('access') === 'ended');
    keepInAddress(computed(() => ({ access: this.install.isEndedOnly() ? 'ended' : '' })));
  }

  ngOnInit(): Promise<void> {
    return this.install.load();
  }

  protected async invite(event: Event) {
    event.preventDefault();
    const field = (event.target as HTMLFormElement).elements.namedItem('invitee');
    const name = (field as HTMLInputElement | null)?.value.trim() ?? '';
    if (name) {
      this.inviteRefusal.set(await this.install.invite(name));
    }
  }

  protected narrow(event: Event): Promise<void> {
    return this.install.narrowToEnded((event.target as HTMLSelectElement).value === 'ended');
  }

  /** Issues a reset link, then moves focus to copying it. */
  protected async issueResetLink(principal: PrincipalView): Promise<void> {
    const shown = this.install.issuedReset();
    await this.settlePrincipal(principal, this.install.issueResetLink(principal));
    if (this.install.issuedReset() !== shown) {
      afterNextRender(() => this.resetLink()?.focusCopy(), { injector: this.injector });
    }
  }

  /** Ends or restores the access asked about, then moves focus to what the change leaves. */
  protected async changeAccess(principal: PrincipalView): Promise<void> {
    await this.settlePrincipal(principal, this.install.changeAccess());
    const changed = this.install.accessChanged();
    if (changed) {
      afterNextRender(() => this.focusAfterChange(changed), { injector: this.injector });
    }
  }

  protected withdraw(invitation: InvitationView): Promise<void> {
    const place = this.install.invitations()?.invitations.indexOf(invitation) ?? 0;
    return this.leaveRow(this.install.withdraw(invitation), {
      refusal: this.inviteRefusal,
      next: () => this.withdrawButtons().at(place) ?? this.invitationsHeading(),
      status: this.invitationWithdrawn,
      said: withdrawnSaid(invitation.name),
    });
  }

  protected withdrawResetLink(link: ResetLinkView): Promise<void> {
    const place = this.install.resetLinks()?.resetLinks.indexOf(link) ?? 0;
    return this.leaveRow(this.install.withdrawResetLink(link), {
      refusal: this.resetRefusal,
      next: () => this.withdrawResetLinkButtons().at(place) ?? this.resetsHeading(),
      status: this.resetLinkWithdrawn,
      said: resetLinkWithdrawnSaid(link.name),
    });
  }

  protected approve(request: SignUpRequestView): Promise<void> {
    const place = this.install.signUp()?.requests.indexOf(request) ?? 0;
    return this.leaveRow(this.install.approve(request), {
      refusal: this.signUpRefusal,
      next: () => this.approveButtons().at(place) ?? this.signUpHeading(),
      status: this.requestAnswered,
      said: approvedSaid(request.name, request.granted.length > 0),
    });
  }

  protected decline(request: SignUpRequestView): Promise<void> {
    const place = this.install.signUp()?.requests.indexOf(request) ?? 0;
    return this.leaveRow(this.install.decline(request), {
      refusal: this.signUpRefusal,
      next: () => this.declineButtons().at(place) ?? this.signUpHeading(),
      status: this.requestAnswered,
      said: declinedSaid(request.name),
    });
  }

  /** Once `change` has taken its row away, moves focus to `next`, then has `status` say so. */
  private async leaveRow(change: Promise<Problem | undefined>, row: LeftRow): Promise<void> {
    row.status.set('');
    const refusal = await change;
    row.refusal.set(refusal);
    if (refusal) {
      return;
    }
    afterNextRender(
      () => {
        row.next()?.nativeElement.focus();
        row.status.set(row.said);
      },
      { injector: this.injector },
    );
  }

  private focusAfterChange({ name, hasEnded }: AccessChanged): void {
    const resetLink = this.resetLink();
    if (resetLink && !hasEnded) {
      resetLink.focusCopy();
      return;
    }
    const row = this.accessButtons().find(
      ({ nativeElement }) => nativeElement.dataset['of'] === name,
    );
    (row ?? this.everyone())?.nativeElement.focus();
  }

  protected async settlePrincipal(
    { name }: PrincipalView,
    change: Promise<Problem | undefined>,
  ): Promise<void> {
    this.principalRefusal.set(undefined);
    const problem = await change;
    this.principalRefusal.set(problem && { name, problem });
  }

  protected async settle(
    refusal: { set(problem: Problem | undefined): void },
    change: Promise<Problem | undefined>,
  ) {
    refusal.set(await change);
  }
}
