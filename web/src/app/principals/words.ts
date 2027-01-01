import { components } from '@contract';
import { Outcome } from '@core/toasts/toasts';

type HeldAccessView = components['schemas']['HeldAccessView'];
type GrantedView = components['schemas']['GrantedView'];
type ScopeAction = components['schemas']['ScopeAction'];

/** What is asked before a change is made: the question, what it ends, and the change itself. */
interface Question {
  readonly question: string;
  readonly consequence: string;
  readonly action: string;
}

/** Whether sign-up is open, in words. */
export function signUpSaid(isOpen: boolean): string {
  return isOpen
    ? $localize`:@@sign-up.open:Sign-up is open.`
    : $localize`:@@sign-up.closed:Sign-up is closed.`;
}

/** The change that turns sign-up the other way, in words. */
export function signUpSwitchSaid(isOpen: boolean): string {
  return isOpen
    ? $localize`:@@sign-up.close:Close sign-up`
    : $localize`:@@sign-up.open-it:Open sign-up`;
}

/** What came of opening or closing sign-up. */
export function signUpOutcome(isOpen: boolean): Outcome {
  return isOpen
    ? {
        done: $localize`:@@sign-up.opened:Sign-up is now open.`,
        refused: $localize`:@@sign-up.not-opened:Could not open sign-up.`,
      }
    : {
        done: $localize`:@@sign-up.has-closed:Sign-up is now closed.`,
        refused: $localize`:@@sign-up.not-closed:Could not close sign-up.`,
      };
}

/** Whether a second factor is required of everyone, in words. */
export function policySaid(isRequired: boolean): string {
  return isRequired
    ? $localize`:@@second-factor-policy.required:Required of everyone.`
    : $localize`:@@second-factor-policy.left:Left to each.`;
}

/** The change that turns the second-factor policy the other way, in words. */
export function policyChangeSaid(isRequired: boolean): string {
  return isRequired
    ? $localize`:@@second-factor-policy.leave:Leave to each`
    : $localize`:@@second-factor-policy.require:Require of everyone`;
}

/** What came of changing the second-factor policy. */
export function policyOutcome(isRequired: boolean): Outcome {
  return isRequired
    ? {
        done: $localize`:@@second-factor-policy.now-required:A second factor is now required of everyone.`,
        refused: $localize`:@@second-factor-policy.not-required:Could not require a second factor of everyone.`,
      }
    : {
        done: $localize`:@@second-factor-policy.now-left:Second factors are now left to each.`,
        refused: $localize`:@@second-factor-policy.not-left:Could not leave second factors to each.`,
      };
}

/** What kind of principal one is, in words. */
export function principalKindSaid(kind: string): string {
  return kind === 'service'
    ? $localize`:@@principal-kind.service:service account`
    : $localize`:@@principal-kind.person:person`;
}

export function withdrawSaid(name: string): string {
  return $localize`:@@invitation.withdraw:Withdraw the invitation for ${name}:name:…`;
}

export function invitationWithdrawalQuestion(name: string): Question {
  return {
    question: $localize`:@@invitation.withdraw-question:Withdraw ${name}:name:’s invitation?`,
    consequence: $localize`:@@invitation.withdraw-consequence:Its link stops working now. To let them join later, invite them again.`,
    action: $localize`:@@invitation.withdraw-action:Withdraw invitation`,
  };
}

export function invitationWithdrawalOutcome(name: string): Outcome {
  return {
    done: $localize`:@@invitation.withdrawn:${name}:name:’s invitation is withdrawn.`,
    refused: $localize`:@@invitation.not-withdrawn:Could not withdraw ${name}:name:’s invitation.`,
  };
}

export function approveSaid(name: string): string {
  return $localize`:@@sign-up-request.approve:Approve ${name}:name:`;
}

export function declineSaid(name: string): string {
  return $localize`:@@sign-up-request.decline:Decline ${name}:name:…`;
}

export function decliningQuestion(name: string): Question {
  return {
    question: $localize`:@@sign-up-request.decline-question:Decline ${name}:name:’s request?`,
    consequence: $localize`:@@sign-up-request.decline-consequence:Their request is deleted, with the password they chose. They can ask again while sign-up is open.`,
    action: $localize`:@@sign-up-request.decline-action:Decline request`,
  };
}

export function decliningOutcome(name: string): Outcome {
  return {
    done: $localize`:@@sign-up-request.declined:${name}:name:’s request is declined.`,
    refused: $localize`:@@sign-up-request.not-declined:Could not decline ${name}:name:’s request.`,
  };
}

export function resetFactorsSaid(name: string): string {
  return $localize`:@@principal.reset-factors:Reset second factors of ${name}:name:…`;
}

/** What is asked before a person's second factors are reset. */
export function resetFactorsQuestion(name: string): string {
  return $localize`:@@principal.reset-factors-question:Reset ${name}:name:’s second factors?`;
}

export function factorsResetOutcome(name: string): Outcome {
  return {
    done: $localize`:@@principal.factors-reset:The second factors of ${name}:name: are reset.`,
    refused: $localize`:@@principal.factors-not-reset:Could not reset ${name}:name:’s second factors.`,
  };
}

export function invitationLinkSaid(name: string): string {
  return $localize`:@@invitation.link:the invitation link for ${name}:name:`;
}

/** What leaving asks while the invitation link for `name` is shown once. */
export function invitationLinkLeavingQuestion(name: string): string {
  return $localize`:@@leave.invitation-link:Leave? The invitation link for ${name}:name: is shown only here, and leaving loses it.`;
}

export function issueResetLinkSaid(name: string): string {
  return $localize`:@@password-reset.issue:Issue a password reset link for ${name}:name:`;
}

export function withdrawResetLinkSaid(name: string): string {
  return $localize`:@@password-reset.withdraw:Withdraw the reset link for ${name}:name:…`;
}

export function resetLinkWithdrawalQuestion(name: string): Question {
  return {
    question: $localize`:@@password-reset.withdraw-question:Withdraw ${name}:name:’s reset link?`,
    consequence: $localize`:@@password-reset.withdraw-consequence:It stops working now. If they still need a new password, issue them another link.`,
    action: $localize`:@@password-reset.withdraw-action:Withdraw reset link`,
  };
}

export function resetLinkWithdrawalOutcome(name: string): Outcome {
  return {
    done: $localize`:@@password-reset.withdrawn:${name}:name:’s reset link is withdrawn.`,
    refused: $localize`:@@password-reset.not-withdrawn:Could not withdraw ${name}:name:’s reset link.`,
  };
}

export function resetLinkNotIssuedSaid(name: string): string {
  return $localize`:@@password-reset.not-issued:Could not issue a password reset link for ${name}:name:.`;
}

export function resetLinkSaid(name: string): string {
  return $localize`:@@password-reset.link:the reset link for ${name}:name:`;
}

/** What leaving asks while the reset link for `name` is shown once. */
export function resetLinkLeavingQuestion(name: string): string {
  return $localize`:@@leave.reset-link:Leave? The reset link for ${name}:name: is shown only here, and leaving loses it.`;
}

export function endAccessSaid(name: string): string {
  return $localize`:@@access.end:End access for ${name}:name:…`;
}

export function restoreAccessSaid(name: string): string {
  return $localize`:@@access.restore:Restore access for ${name}:name:…`;
}

/** What is asked before a person's access ends, or is restored. */
export function accessQuestion(name: string, hasEnded: boolean): string {
  return hasEnded
    ? $localize`:@@access.restore-question:Restore ${name}:name:’s access?`
    : $localize`:@@access.end-question:End ${name}:name:’s access?`;
}

/** The change confirmed, on its button. */
export function accessActionSaid(hasEnded: boolean): string {
  return hasEnded
    ? $localize`:@@access.restore-action:Restore access`
    : $localize`:@@access.end-action:End access`;
}

/** What ending a person's access stops, and which repositories lose an administrator. */
export function endingSaid(held: HeldAccessView): string {
  return [
    sessionsEndingSaid(held.sessions),
    tokensEndingSaid(held.tokens),
    ...administeredSaid(held.administeredRepositories),
    $localize`:@@access.service-accounts:Service accounts’ tokens are not theirs and keep working: revoke any they could have copied.`,
  ].join(' ');
}

function sessionsEndingSaid(count: number): string {
  switch (count) {
    case 0:
      return $localize`:@@access.no-session:They have no session open.`;
    case 1:
      return $localize`:@@access.one-session:Their session ends now.`;
    default:
      return $localize`:@@access.sessions:Their ${count}:count: sessions end now.`;
  }
}

function tokensEndingSaid(count: number): string {
  switch (count) {
    case 0:
      return $localize`:@@access.no-token:They hold no token.`;
    case 1:
      return $localize`:@@access.one-token:Their token is refused from its next request.`;
    default:
      return $localize`:@@access.tokens:Their ${count}:count: tokens are refused from their next request.`;
  }
}

function administeredSaid(repositories: string[]): string[] {
  return repositories.length
    ? [
        $localize`:@@access.administered:They administer ${listed(repositories)}:repositories:; anyone else who administers those still does.`,
      ]
    : [];
}

function listed(names: string[]): string {
  return new Intl.ListFormat($localize.locale ?? 'en', { type: 'conjunction' }).format(names);
}

/** How a person whose access is restored signs in again. */
export function restoringSaid(signsInWithAPassword: boolean): string {
  return signsInWithAPassword
    ? $localize`:@@access.restore-password:They sign in again with a new password, from a link shown once. Their API tokens stay revoked.`
    : $localize`:@@access.restore-provider:They sign in again through your identity provider. Their API tokens stay revoked.`;
}

/** What came of ending a person's access, or of restoring one that `hadEnded`. */
export function accessOutcome(name: string, hadEnded: boolean): Outcome {
  return hadEnded
    ? {
        done: $localize`:@@access.is-restored:${name}:name:’s access is restored.`,
        refused: $localize`:@@access.not-restored:Could not restore ${name}:name:’s access.`,
      }
    : {
        done: $localize`:@@access.has-ended:${name}:name:’s access has ended.`,
        refused: $localize`:@@access.not-ended:Could not end ${name}:name:’s access.`,
      };
}

const actionWords: Record<ScopeAction, () => string> = {
  read: () => $localize`:@@granted.read:read`,
  write: () => $localize`:@@granted.write:write`,
  promote: () => $localize`:@@granted.promote:promote`,
  administer: () => $localize`:@@granted.administer:administer`,
  waive: () => $localize`:@@granted.waive:waive`,
  set_policy: () => $localize`:@@granted.set-policy:set the policy`,
};

function grantedOnSaid({ repository, actions }: GrantedView): string {
  const granted = listed(actions.map((action) => actionWords[action]()));
  return $localize`:@@granted.on:${granted}:actions: on ${repository}:repository:`;
}

/** What approving gives, more than read first; several read-only repositories are set `aside`. */
export function approvingGives(granted: GrantedView[]): {
  named: GrantedView[];
  aside: GrantedView[];
} {
  const isReadOnly = ({ actions }: GrantedView) => actions.every((action) => action === 'read');
  const more = granted.filter((repository) => !isReadOnly(repository));
  const readOnly = granted.filter(isReadOnly);
  return readOnly.length > 1
    ? { named: more, aside: readOnly }
    : { named: [...more, ...readOnly], aside: [] };
}

/** What approving a request gives its name, by the repositories `named`. */
export function approvingGivesSaid(name: string, named: GrantedView[]): string {
  if (!named.length) {
    return $localize`:@@sign-up-request.gives-read-only:Approving gives ${name}:name: read only.`;
  }
  const granted = listed(named.map(grantedOnSaid));
  return $localize`:@@sign-up-request.gives:Approving gives ${name}:name: ${granted}:granted:.`;
}

/** What came of approving a request, and whether the declaration grants its name anything. */
export function approvalOutcome(name: string, isGranted: boolean): Outcome {
  return {
    done: isGranted
      ? $localize`:@@sign-up-request.approved-granted:${name}:name: is approved, with what the repositories’ declaration grants them.`
      : $localize`:@@sign-up-request.approved:${name}:name: is approved.`,
    refused: $localize`:@@sign-up-request.not-approved:Could not approve ${name}:name:.`,
  };
}
