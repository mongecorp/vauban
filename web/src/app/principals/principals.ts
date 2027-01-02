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
} from '@angular/core';
import { DatePipe } from '@angular/common';
import { ActivatedRoute } from '@angular/router';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { Change, FreshProof } from '@core/fresh-proof/fresh-proof';
import { Outcome, Toasts } from '@core/toasts/toasts';
import { Confirmation } from '@shared/confirmation';
import { FitsTheWindow } from '@shared/dialog-fit';
import { keepInAddress } from '@shared/filters-in-address';
import { FreshProofDialog } from '@shared/fresh-proof-dialog';
import { KeepsSecret, ShowsASecret } from '@shared/leave-guard';
import { Refusal } from '@shared/refusal';
import { signCross, signKey, signReset, signRestore, signRevoke } from '@shared/signs';
import { Snippet } from '@shared/snippet';
import { TableImports } from '@shared/table';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmLabelImports } from '@spartan-ng/helm/label';
import { HlmTabsImports } from '@spartan-ng/helm/tabs';
import { HlmTooltip } from '@spartan-ng/helm/tooltip';
import { InstallPrincipals } from './install-principals';
import {
  accessActionSaid,
  accessOutcome,
  accessQuestion,
  approvalOutcome,
  approveSaid,
  approvingGives,
  approvingGivesSaid,
  decliningOutcome,
  decliningQuestion,
  declineSaid,
  endAccessSaid,
  endingSaid,
  factorsResetOutcome,
  invitationLinkLeavingQuestion,
  invitationLinkSaid,
  invitationWithdrawalOutcome,
  invitationWithdrawalQuestion,
  issueResetLinkSaid,
  policyChangeSaid,
  policyOutcome,
  policySaid,
  principalKindSaid,
  resetFactorsQuestion,
  resetFactorsSaid,
  resetLinkLeavingQuestion,
  resetLinkNotIssuedSaid,
  resetLinkSaid,
  resetLinkWithdrawalOutcome,
  resetLinkWithdrawalQuestion,
  restoreAccessSaid,
  restoringSaid,
  signUpOutcome,
  signUpSaid,
  signUpSwitchSaid,
  withdrawResetLinkSaid,
  withdrawSaid,
} from './words';
import { Page } from '@shared/page';
import { InFlight, Sending } from '@shared/sending';

type InvitationView = components['schemas']['InvitationView'];
type PrincipalView = components['schemas']['PrincipalView'];
type Problem = components['schemas']['Problem'];
type ResetLinkView = components['schemas']['ResetLinkView'];
type SecondFactorPolicyView = components['schemas']['SecondFactorPolicyView'];
type SignUpRequestsView = components['schemas']['SignUpRequestsView'];
type SignUpRequestView = components['schemas']['SignUpRequestView'];

/** A change a row asks about before it is made. */
interface AskedChange {
  readonly question: string;
  readonly consequence: string;
  readonly action: string;
  readonly make: () => Promise<void>;
}

/** Principals: who joins the install, and how everyone signs in. */
@Component({
  selector: 'vb-principals',
  imports: [
    Page,
    Confirmation,
    FitsTheWindow,
    HlmDialogImports,
    HlmTabsImports,
    HlmTooltip,
    NgIcon,
    TableImports,
    DatePipe,
    FreshProofDialog,
    HlmButtonImports,
    HlmInputImports,
    HlmLabelImports,
    KeepsSecret,
    Refusal,
    Sending,
    Snippet,
  ],
  providers: [
    FreshProof,
    InstallPrincipals,
    provideIcons({ signCross, signKey, signReset, signRestore, signRevoke }),
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage class="gap-6">
      <header class="flex flex-wrap items-start justify-between gap-4">
        <div class="flex flex-1 basis-80 flex-col gap-1">
          <h1 class="page-title" i18n>Principals</h1>
          <p class="text-muted-foreground text-sm" i18n>
            Who joins the install, and how everyone signs in.
          </p>
        </div>
        @if (install.invitations()) {
          <button hlmBtn type="button" (click)="startInviting()" i18n>Invite a person</button>
        }
      </header>
      @if (!install.isOffered()) {
        <p class="text-muted-foreground" i18n>There are no principals for you to administer.</p>
      }
      @if (install.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (install.issued(); as issued) {
        <div class="flex flex-col gap-2 shown-once p-4" [vbKeepsSecret]="leavingQuestion()">
          <p class="font-medium" i18n>The link for {{ issued.name }} — shown once, here, now</p>
          <vb-snippet
            #invitationLink
            [text]="issued.link ?? issued.secret"
            [names]="said.invitationLink(issued.name)"
          />
          <p class="text-muted-foreground text-sm" i18n>
            Leaving this page loses it, and the page asks before you leave.
          </p>
        </div>
      }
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
            {{ issued.name }} yourself: Vauban sends no mail. Using it signs {{ issued.name }} out
            everywhere else; their second factors stay.
          </p>
          @if (install.isRestoringLink()) {
            <p class="text-muted-foreground text-sm" i18n>The API tokens they had stay revoked.</p>
          } @else {
            <p class="text-muted-foreground text-sm" i18n>
              Their API tokens keep working. Revoke them if the account may have been misused.
            </p>
          }
        </div>
      }

      @if (install.policy(); as policy) {
        <section
          aria-labelledby="second-factor-policy"
          class="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm"
        >
          <h2 id="second-factor-policy" class="section-title" i18n>Second factors</h2>
          <p>{{ said.policy(policy.isRequired) }}</p>
          <button
            hlmBtn
            variant="outline"
            size="sm"
            type="button"
            [vbSending]="inFlight.has('policy')"
            (click)="changePolicy(policy)"
          >
            {{ said.policyChange(policy.isRequired) }}
          </button>
        </section>
      }
      @if (opened(); as opened) {
        <hlm-tabs [tab]="opened" (tabActivated)="chosen.set($event)" class="gap-4">
          <div class="overflow-x-auto">
            <hlm-tabs-list aria-label="Principals by standing" i18n-aria-label>
              @if (install.principals()) {
                <button [hlmTabsTrigger]="'everyone'" i18n>Everyone</button>
              }
              @if (install.invitations(); as invitations) {
                <button [hlmTabsTrigger]="'invitations'" i18n>
                  Invitations ({{ invitations.invitations.length }})
                </button>
              }
              @if (install.signUp(); as signUp) {
                <button [hlmTabsTrigger]="'sign-up'" i18n>
                  Sign-up ({{ signUp.requests.length }})
                </button>
              }
              @if (install.resetLinks(); as resetLinks) {
                <button [hlmTabsTrigger]="'password-resets'" i18n>
                  Password resets ({{ resetLinks.resetLinks.length }})
                </button>
              }
            </hlm-tabs-list>
          </div>
          @if (install.principals(); as principals) {
            <section [hlmTabsContent]="'everyone'" class="flex flex-col gap-3">
              <h2
                #everyone
                id="everyone"
                tabindex="-1"
                class="section-title sr-only focus:not-sr-only"
                i18n
              >
                Everyone
              </h2>
              <div class="flex items-center gap-2">
                <label hlmLabel for="access" i18n>Show</label>
                <select hlmInput id="access" class="w-auto" (change)="narrow($event)">
                  <option value="" i18n>All</option>
                  <option value="ended" [selected]="install.isEndedOnly()" i18n>
                    Access ended
                  </option>
                </select>
              </div>
              <table vbTable>
                <thead vbTableHead>
                  <tr>
                    <th vbHeaderCell scope="col" i18n>Name</th>
                    <th vbHeaderCell scope="col" class="w-36 max-sm:hidden" i18n>Kind</th>
                    <th vbHeaderCell scope="col" class="w-28 pr-0!">
                      <span class="sr-only" i18n>Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody vbTableBody>
                  @for (principal of principals; track principal.name) {
                    <tr>
                      <th vbCell scope="row" class="wrap-anywhere">
                        <span
                          class="font-medium"
                          [class.text-muted-foreground]="principal.accessEnded"
                          >{{ principal.name }}</span
                        >
                        <span class="block text-xs">
                          <span class="text-muted-foreground sm:hidden">{{
                            said.principalKind(principal.kind)
                          }}</span>
                          @if (principal.accessEnded) {
                            <span class="sm:hidden"> · </span>
                            <strong class="font-medium" i18n>Access ended</strong>
                          }
                        </span>
                      </th>
                      <td vbCell class="text-muted-foreground max-sm:hidden">
                        {{ said.principalKind(principal.kind) }}
                      </td>
                      <td vbCell class="pr-0!">
                        <div class="flex justify-end">
                          @if (principal.affordances.issueResetLink) {
                            <button
                              hlmBtn
                              variant="ghost"
                              size="icon"
                              type="button"
                              hlmTooltip="Issue a password reset link"
                              i18n-hlmTooltip
                              [attr.aria-label]="said.issueResetLink(principal.name)"
                              [vbSending]="inFlight.has('reset link of ' + principal.name)"
                              (click)="issueResetLink(principal)"
                            >
                              <ng-icon name="signKey" aria-hidden="true" />
                            </button>
                          }
                          @if (principal.affordances.resetFactors) {
                            <button
                              hlmBtn
                              variant="ghost"
                              size="icon"
                              type="button"
                              hlmTooltip="Reset second factors…"
                              i18n-hlmTooltip
                              [attr.aria-label]="said.resetFactors(principal.name)"
                              [vbSending]="inFlight.has('factors of ' + principal.name)"
                              (click)="install.factorsAtStake.set(principal)"
                            >
                              <ng-icon name="signReset" aria-hidden="true" />
                            </button>
                          }
                          @if (principal.affordances.endAccess) {
                            <button
                              #access
                              hlmBtn
                              variant="ghost"
                              size="icon"
                              type="button"
                              hlmTooltip="End access…"
                              i18n-hlmTooltip
                              [attr.data-of]="principal.name"
                              [attr.aria-label]="said.endAccess(principal.name)"
                              [vbSending]="inFlight.has('access of ' + principal.name)"
                              (click)="considerAccess(principal)"
                            >
                              <ng-icon name="signRevoke" aria-hidden="true" />
                            </button>
                          } @else if (principal.affordances.restoreAccess) {
                            <button
                              #access
                              hlmBtn
                              variant="ghost"
                              size="icon"
                              type="button"
                              hlmTooltip="Restore access…"
                              i18n-hlmTooltip
                              [attr.data-of]="principal.name"
                              [attr.aria-label]="said.restoreAccess(principal.name)"
                              [vbSending]="inFlight.has('access of ' + principal.name)"
                              (click)="considerAccess(principal)"
                            >
                              <ng-icon name="signRestore" aria-hidden="true" />
                            </button>
                          }
                        </div>
                      </td>
                    </tr>
                  } @empty {
                    @if (install.isEndedOnly()) {
                      <tr>
                        <td vbCell colspan="3" class="text-muted-foreground" i18n>
                          Nobody’s access has ended.
                        </td>
                      </tr>
                    }
                  }
                </tbody>
              </table>
              @if (install.nextPrincipals(); as next) {
                <button
                  hlmBtn
                  variant="outline"
                  type="button"
                  class="self-start"
                  [vbSending]="inFlight.has(next.href)"
                  (click)="inFlight.once(next.href, () => install.morePrincipals())"
                  i18n
                >
                  More principals
                </button>
              }
            </section>
          }
          @if (install.invitations(); as invitations) {
            <section [hlmTabsContent]="'invitations'">
              <h2
                #invitationsHeading
                id="invitations"
                tabindex="-1"
                class="section-title sr-only focus:not-sr-only"
                i18n
              >
                Invitations
              </h2>
              <table vbTable>
                <thead vbTableHead>
                  <tr>
                    <th vbHeaderCell scope="col" i18n>Name</th>
                    <th vbHeaderCell scope="col" class="w-10 pr-0!">
                      <span class="sr-only" i18n>Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody vbTableBody>
                  @for (invitation of invitations.invitations; track invitation.name) {
                    <tr>
                      <th vbCell scope="row" class="font-medium! wrap-anywhere">
                        {{ invitation.name }}
                      </th>
                      <td vbCell class="pr-0! text-right">
                        <button
                          #invitationWithdrawal
                          hlmBtn
                          variant="ghost"
                          size="icon"
                          type="button"
                          hlmTooltip="Withdraw…"
                          i18n-hlmTooltip
                          [attr.aria-label]="said.withdraw(invitation.name)"
                          [vbSending]="inFlight.has('withdraw invitation of ' + invitation.name)"
                          (click)="askToWithdraw(invitation)"
                        >
                          <ng-icon name="signCross" aria-hidden="true" />
                        </button>
                      </td>
                    </tr>
                  } @empty {
                    <tr>
                      <td vbCell colspan="2" class="text-muted-foreground" i18n>
                        No invitation is pending.
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </section>
          }
          @if (install.signUp(); as signUp) {
            <section [hlmTabsContent]="'sign-up'" class="flex flex-col gap-3">
              <h2
                #signUpHeading
                id="sign-up"
                tabindex="-1"
                class="section-title sr-only focus:not-sr-only"
                i18n
              >
                Sign-up
              </h2>
              <div class="flex flex-wrap items-center gap-3 text-sm">
                <p>{{ said.signUp(signUp.isOpen) }}</p>
                <button
                  hlmBtn
                  variant="outline"
                  size="sm"
                  type="button"
                  [vbSending]="inFlight.has('sign-up')"
                  (click)="switchSignUp(signUp)"
                >
                  {{ said.signUpSwitch(signUp.isOpen) }}
                </button>
              </div>
              <table vbTable>
                <thead vbTableHead>
                  <tr>
                    <th vbHeaderCell scope="col" class="w-1/3" i18n>Name</th>
                    <th vbHeaderCell scope="col" i18n>What approving gives</th>
                    <th vbHeaderCell scope="col" class="w-32 pr-0!">
                      <span class="sr-only" i18n>Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody vbTableBody>
                  @for (request of signUp.requests; track request.name) {
                    <tr>
                      <th vbCell scope="row" class="font-medium! wrap-anywhere">
                        {{ request.name }}
                      </th>
                      <td vbCell>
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
                      </td>
                      <td vbCell class="pr-0!">
                        <div class="flex items-center justify-end">
                          <button
                            #approval
                            hlmBtn
                            size="sm"
                            type="button"
                            [attr.aria-label]="said.approve(request.name)"
                            [attr.aria-describedby]="
                              request.granted.length ? 'gives-' + request.name : null
                            "
                            [vbSending]="inFlight.has('approve ' + request.name)"
                            (click)="approve(request)"
                            i18n
                          >
                            Approve
                          </button>
                          <button
                            #declining
                            hlmBtn
                            variant="ghost"
                            size="icon"
                            type="button"
                            hlmTooltip="Decline…"
                            i18n-hlmTooltip
                            [attr.aria-label]="said.decline(request.name)"
                            [vbSending]="inFlight.has('decline ' + request.name)"
                            (click)="askToDecline(request)"
                          >
                            <ng-icon name="signCross" aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  } @empty {
                    <tr>
                      <td vbCell colspan="3" class="text-muted-foreground" i18n>
                        No request is waiting.
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </section>
          }
          @if (install.resetLinks(); as resetLinks) {
            <section [hlmTabsContent]="'password-resets'">
              <h2
                #resetsHeading
                id="password-resets"
                tabindex="-1"
                class="section-title sr-only focus:not-sr-only"
                i18n
              >
                Password resets
              </h2>
              <table vbTable>
                <thead vbTableHead>
                  <tr>
                    <th vbHeaderCell scope="col" i18n>Name</th>
                    <th vbHeaderCell scope="col" class="w-10 pr-0!">
                      <span class="sr-only" i18n>Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody vbTableBody>
                  @for (link of resetLinks.resetLinks; track link.name) {
                    <tr>
                      <th vbCell scope="row" class="font-medium! wrap-anywhere">{{ link.name }}</th>
                      <td vbCell class="pr-0! text-right">
                        <button
                          #resetLinkWithdrawal
                          hlmBtn
                          variant="ghost"
                          size="icon"
                          type="button"
                          hlmTooltip="Withdraw…"
                          i18n-hlmTooltip
                          [attr.aria-label]="said.withdrawResetLink(link.name)"
                          [vbSending]="inFlight.has('withdraw reset link of ' + link.name)"
                          (click)="askToWithdrawResetLink(link)"
                        >
                          <ng-icon name="signCross" aria-hidden="true" />
                        </button>
                      </td>
                    </tr>
                  } @empty {
                    <tr>
                      <td vbCell colspan="2" class="text-muted-foreground" i18n>
                        No reset link is waiting.
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </section>
          }
        </hlm-tabs>
      }
      @if (isInviting()) {
        <hlm-dialog [state]="'open'" (closed)="isInviting.set(false)">
          <ng-template hlmDialogPortal>
            <hlm-dialog-content vbFitsTheWindow>
              <hlm-dialog-header><h2 hlmDialogTitle i18n>Invite a person</h2></hlm-dialog-header>
              <form class="flex flex-col gap-4" (submit)="invite($event)">
                <div class="flex flex-col gap-1">
                  <label hlmLabel for="invitee" i18n>Name of the person to invite</label>
                  <input hlmInput id="invitee" type="text" autocomplete="off" />
                </div>
                @if (inviteRefusal(); as refusal) {
                  <vb-refusal [problem]="refusal" />
                }
                <button
                  hlmBtn
                  type="submit"
                  class="self-start"
                  [vbSending]="inFlight.has('invite')"
                  i18n
                >
                  Invite
                </button>
              </form>
            </hlm-dialog-content>
          </ng-template>
        </hlm-dialog>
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
          (confirmed)="resetFactors(principal)"
          (cancelled)="install.factorsAtStake.set(undefined)"
        />
      }
      @if (askedChange(); as asked) {
        <vb-confirmation
          [question]="asked.question"
          [consequence]="asked.consequence"
          [action]="asked.action"
          [isAsking]="true"
          (confirmed)="makeAskedChange(asked)"
          (cancelled)="askedChange.set(undefined)"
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
  protected readonly inFlight = new InFlight();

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
  };

  protected readonly isInviting = signal(false);
  protected readonly chosen = signal<string | undefined>(undefined);
  /** The list on screen: the one chosen, or the first of those read. */
  protected readonly opened = computed(() => {
    if (this.chosen() || this.install.principals()) {
      return this.chosen() ?? 'everyone';
    }
    if (this.install.invitations()) {
      return 'invitations';
    }
    if (this.install.signUp()) {
      return 'sign-up';
    }
    return this.install.resetLinks() ? 'password-resets' : undefined;
  });
  protected readonly inviteRefusal = signal<Problem | undefined>(undefined);
  /** The withdrawal or the decline asked about before it is made. */
  protected readonly askedChange = signal<AskedChange | undefined>(undefined);

  private readonly toasts = inject(Toasts);
  private readonly injector = inject(Injector);
  private readonly asked = inject(ActivatedRoute).snapshot.queryParamMap;
  private readonly everyone = viewChild<ElementRef<HTMLElement>>('everyone');
  private readonly accessButtons = viewChildren<ElementRef<HTMLElement>>('access');
  private readonly invitationLink = viewChild<Snippet>('invitationLink');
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

  protected startInviting(): void {
    this.inviteRefusal.set(undefined);
    this.isInviting.set(true);
  }

  /** Invites the person named, then moves focus to copying their link. */
  protected async invite(event: Event) {
    event.preventDefault();
    const field = (event.target as HTMLFormElement).elements.namedItem('invitee');
    const name = (field as HTMLInputElement | null)?.value.trim() ?? '';
    if (name) {
      const shown = this.install.issued();
      this.inviteRefusal.set(await this.inFlight.once('invite', () => this.install.invite(name)));
      if (this.install.issued() !== shown) {
        this.isInviting.set(false);
        afterNextRender(() => this.invitationLink()?.focusCopy(), { injector: this.injector });
      }
    }
  }

  protected narrow(event: Event): Promise<void> {
    return this.install.narrowToEnded((event.target as HTMLSelectElement).value === 'ended');
  }

  /** Issues a reset link, then moves focus to copying it. */
  protected async issueResetLink(principal: PrincipalView): Promise<void> {
    const issued = await this.inFlight.once(`reset link of ${principal.name}`, () =>
      this.install.issueResetLink(principal),
    );
    if (issued && 'problem' in issued) {
      this.toasts.refuse(resetLinkNotIssuedSaid(principal.name), issued.problem);
    } else if (issued && 'answer' in issued) {
      afterNextRender(() => this.resetLink()?.focusCopy(), { injector: this.injector });
    }
  }

  /** Asks before a person's access ends or is restored, once what it holds is read. */
  protected async considerAccess(principal: PrincipalView): Promise<void> {
    const read = await this.inFlight.once(`access of ${principal.name}`, () =>
      this.install.considerAccess(principal),
    );
    if (read && 'problem' in read) {
      const { refused } = accessOutcome(principal.name, principal.accessEnded);
      this.toasts.refuse(refused, read.problem);
    }
  }

  /** Ends or restores the access asked about, then moves focus to what the change leaves. */
  protected async changeAccess({ name, accessEnded }: PrincipalView): Promise<void> {
    const changed = await this.inFlight.once(`access of ${name}`, () =>
      this.install.changeAccess(),
    );
    this.toasts.settle(changed, accessOutcome(name, accessEnded), () =>
      this.focusAfterChange(name, !accessEnded),
    );
  }

  protected async resetFactors({ name }: PrincipalView): Promise<void> {
    const reset = await this.inFlight.once(`factors of ${name}`, () => this.install.resetFactors());
    this.toasts.settle(reset, factorsResetOutcome(name));
  }

  protected async switchSignUp(signUp: SignUpRequestsView): Promise<void> {
    const switched = await this.inFlight.once('sign-up', () => this.install.switchSignUp(signUp));
    this.toasts.settle(switched, signUpOutcome(!signUp.isOpen));
  }

  protected async changePolicy(policy: SecondFactorPolicyView): Promise<void> {
    const isRequired = !policy.isRequired;
    const changed = await this.inFlight.once('policy', () =>
      this.install.changePolicy(policy, isRequired),
    );
    this.toasts.settle(changed, policyOutcome(isRequired));
  }

  protected askToWithdraw(invitation: InvitationView): void {
    this.askedChange.set({
      ...invitationWithdrawalQuestion(invitation.name),
      make: () => this.withdraw(invitation),
    });
  }

  protected askToWithdrawResetLink(link: ResetLinkView): void {
    this.askedChange.set({
      ...resetLinkWithdrawalQuestion(link.name),
      make: () => this.withdrawResetLink(link),
    });
  }

  protected askToDecline(request: SignUpRequestView): void {
    this.askedChange.set({
      ...decliningQuestion(request.name),
      make: () => this.decline(request),
    });
  }

  protected makeAskedChange(asked: AskedChange): Promise<void> {
    this.askedChange.set(undefined);
    return asked.make();
  }

  private withdraw(invitation: InvitationView): Promise<void> {
    const place = this.install.invitations()?.invitations.indexOf(invitation) ?? 0;
    return this.leaveRow(
      this.inFlight.once(`withdraw invitation of ${invitation.name}`, () =>
        this.install.withdraw(invitation),
      ),
      invitationWithdrawalOutcome(invitation.name),
      () => this.withdrawButtons().at(place) ?? this.invitationsHeading(),
    );
  }

  private withdrawResetLink(link: ResetLinkView): Promise<void> {
    const place = this.install.resetLinks()?.resetLinks.indexOf(link) ?? 0;
    return this.leaveRow(
      this.inFlight.once(`withdraw reset link of ${link.name}`, () =>
        this.install.withdrawResetLink(link),
      ),
      resetLinkWithdrawalOutcome(link.name),
      () => this.withdrawResetLinkButtons().at(place) ?? this.resetsHeading(),
    );
  }

  protected approve(request: SignUpRequestView): Promise<void> {
    const place = this.install.signUp()?.requests.indexOf(request) ?? 0;
    return this.leaveRow(
      this.inFlight.once(`approve ${request.name}`, () => this.install.approve(request)),
      approvalOutcome(request.name, request.granted.length > 0),
      () => this.approveButtons().at(place) ?? this.signUpHeading(),
    );
  }

  private decline(request: SignUpRequestView): Promise<void> {
    const place = this.install.signUp()?.requests.indexOf(request) ?? 0;
    return this.leaveRow(
      this.inFlight.once(`decline ${request.name}`, () => this.install.decline(request)),
      decliningOutcome(request.name),
      () => this.declineButtons().at(place) ?? this.signUpHeading(),
    );
  }

  /** Once `change` has taken its row away, moves focus to `next`, then says so. */
  private async leaveRow(
    change: Promise<Change<unknown> | undefined>,
    outcome: Outcome,
    next: () => ElementRef<HTMLElement> | undefined,
  ): Promise<void> {
    this.toasts.settle(await change, outcome, () => next()?.nativeElement.focus());
  }

  private focusAfterChange(name: string, hasEnded: boolean): void {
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
}
