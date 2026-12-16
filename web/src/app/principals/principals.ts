import {
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  OnInit,
  signal,
} from '@angular/core';
import { components } from '@contract';
import { FreshProof } from '@core/fresh-proof/fresh-proof';
import { FreshProofDialog } from '@shared/fresh-proof-dialog';
import { KeepsSecret, ShowsASecret } from '@shared/leave-guard';
import { Refusal } from '@shared/refusal';
import { Snippet } from '@shared/snippet';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmLabelImports } from '@spartan-ng/helm/label';
import { InstallPrincipals } from './install-principals';
import {
  approveSaid,
  declineSaid,
  invitationLinkLeavingQuestion,
  invitationLinkSaid,
  policyChangeSaid,
  policySaid,
  principalKindSaid,
  resetFactorsSaid,
  signUpSaid,
  signUpSwitchSaid,
  withdrawSaid,
} from './words';

type Problem = components['schemas']['Problem'];

/** Principals: who joins the install, and how everyone signs in. */
@Component({
  selector: 'vb-principals',
  imports: [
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
    <section class="flex max-w-3xl flex-col gap-8 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Principals</h1>
        <p class="text-muted-foreground" i18n>Who joins the install, and how everyone signs in.</p>
      </header>
      @if (!install.isOffered()) {
        <p class="text-muted-foreground" i18n>This install offers no principals to administer.</p>
      }
      @if (install.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (install.invitations(); as invitations) {
        <section aria-labelledby="invitations" class="flex flex-col gap-3">
          <h2 id="invitations" class="text-muted-foreground text-xs font-semibold uppercase" i18n>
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
            <div
              class="flex flex-col gap-2 rounded-md border p-4"
              [vbKeepsSecret]="leavingQuestion()"
            >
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
          <ul class="divide-y rounded-md border">
            @for (invitation of invitations.invitations; track invitation.name) {
              <li class="flex items-center justify-between gap-3 p-3 text-sm">
                <span>{{ invitation.name }}</span>
                <button
                  hlmBtn
                  variant="outline"
                  size="sm"
                  type="button"
                  [attr.aria-label]="said.withdraw(invitation.name)"
                  (click)="settle(inviteRefusal, install.withdraw(invitation))"
                  i18n
                >
                  Withdraw
                </button>
              </li>
            } @empty {
              <li class="text-muted-foreground p-3 text-sm" i18n>No invitation is pending.</li>
            }
          </ul>
        </section>
      }
      @if (install.signUp(); as signUp) {
        <section aria-labelledby="sign-up" class="flex flex-col gap-3">
          <h2 id="sign-up" class="text-muted-foreground text-xs font-semibold uppercase" i18n>
            Sign-up
          </h2>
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
          <ul class="divide-y rounded-md border">
            @for (request of signUp.requests; track request.name) {
              <li class="flex items-center justify-between gap-3 p-3 text-sm">
                <span>{{ request.name }}</span>
                <span class="flex gap-2">
                  <button
                    hlmBtn
                    size="sm"
                    type="button"
                    [attr.aria-label]="said.approve(request.name)"
                    (click)="settle(signUpRefusal, install.approve(request))"
                    i18n
                  >
                    Approve
                  </button>
                  <button
                    hlmBtn
                    variant="outline"
                    size="sm"
                    type="button"
                    [attr.aria-label]="said.decline(request.name)"
                    (click)="settle(signUpRefusal, install.decline(request))"
                    i18n
                  >
                    Decline
                  </button>
                </span>
              </li>
            } @empty {
              <li class="text-muted-foreground p-3 text-sm" i18n>No request is waiting.</li>
            }
          </ul>
        </section>
      }
      @if (install.policy(); as policy) {
        <section aria-labelledby="second-factor-policy" class="flex flex-col gap-3">
          <h2
            id="second-factor-policy"
            class="text-muted-foreground text-xs font-semibold uppercase"
            i18n
          >
            Second factors
          </h2>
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
          <h2 id="everyone" class="text-muted-foreground text-xs font-semibold uppercase" i18n>
            Everyone
          </h2>
          @if (install.reset(); as reset) {
            <p role="status" class="text-sm" i18n>The second factors of {{ reset }} are reset.</p>
          }
          @if (principalRefusal(); as refusal) {
            <vb-refusal [problem]="refusal" />
          }
          <ul class="divide-y rounded-md border">
            @for (principal of principals; track principal.name) {
              <li class="flex items-center justify-between gap-3 p-3 text-sm">
                <span>
                  {{ principal.name }}
                  <span class="text-muted-foreground">
                    {{ said.principalKind(principal.kind) }}
                  </span>
                </span>
                @if (principal.affordances.resetFactors) {
                  <button
                    hlmBtn
                    variant="outline"
                    size="sm"
                    type="button"
                    [attr.aria-label]="said.resetFactors(principal.name)"
                    (click)="settle(principalRefusal, install.resetFactors(principal))"
                    i18n
                  >
                    Reset second factors
                  </button>
                }
              </li>
            }
          </ul>
          @if (install.nextPrincipals()) {
            <button hlmBtn variant="ghost" type="button" (click)="install.morePrincipals()" i18n>
              More principals
            </button>
          }
        </section>
      }
      <vb-fresh-proof-dialog
        [asked]="install.proof.asked()"
        [refusal]="install.proof.refusal()"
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

  /** What leaving asks while an invitation link is on screen. */
  readonly leavingQuestion = computed(() => {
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
    decline: declineSaid,
    resetFactors: resetFactorsSaid,
    invitationLink: invitationLinkSaid,
  };

  protected readonly inviteRefusal = signal<Problem | undefined>(undefined);
  protected readonly signUpRefusal = signal<Problem | undefined>(undefined);
  protected readonly policyRefusal = signal<Problem | undefined>(undefined);
  protected readonly principalRefusal = signal<Problem | undefined>(undefined);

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

  protected async settle(
    refusal: { set(problem: Problem | undefined): void },
    change: Promise<Problem | undefined>,
  ) {
    refusal.set(await change);
  }
}
