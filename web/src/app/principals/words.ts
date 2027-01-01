import { components } from '@contract';

type HeldAccessView = components['schemas']['HeldAccessView'];
type GrantedView = components['schemas']['GrantedView'];
type ScopeAction = components['schemas']['ScopeAction'];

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

/** What kind of principal one is, in words. */
export function principalKindSaid(kind: string): string {
  return kind === 'service'
    ? $localize`:@@principal-kind.service:service account`
    : $localize`:@@principal-kind.person:person`;
}

export function withdrawSaid(name: string): string {
  return $localize`:@@invitation.withdraw:Withdraw the invitation for ${name}:name:`;
}

export function withdrawnSaid(name: string): string {
  return $localize`:@@invitation.withdrawn:${name}:name:’s invitation is withdrawn.`;
}

export function approveSaid(name: string): string {
  return $localize`:@@sign-up-request.approve:Approve ${name}:name:`;
}

export function declineSaid(name: string): string {
  return $localize`:@@sign-up-request.decline:Decline ${name}:name:`;
}

export function declinedSaid(name: string): string {
  return $localize`:@@sign-up-request.declined:${name}:name:’s request is declined.`;
}

export function resetFactorsSaid(name: string): string {
  return $localize`:@@principal.reset-factors:Reset second factors of ${name}:name:…`;
}

/** What is asked before a person's second factors are reset. */
export function resetFactorsQuestion(name: string): string {
  return $localize`:@@principal.reset-factors-question:Reset ${name}:name:’s second factors?`;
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
  return $localize`:@@password-reset.withdraw:Withdraw the reset link for ${name}:name:`;
}

export function resetLinkWithdrawnSaid(name: string): string {
  return $localize`:@@password-reset.withdrawn:${name}:name:’s reset link is withdrawn.`;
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

/** What became of a person's access. */
export function accessChangedSaid(name: string, hasEnded: boolean): string {
  return hasEnded
    ? $localize`:@@access.has-ended:${name}:name:’s access has ended.`
    : $localize`:@@access.is-restored:${name}:name:’s access is restored.`;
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

/** That a request is approved, and whether the declaration grants its name anything. */
export function approvedSaid(name: string, isGranted: boolean): string {
  return isGranted
    ? $localize`:@@sign-up-request.approved-granted:${name}:name: is approved, with what the repositories’ declaration grants them.`
    : $localize`:@@sign-up-request.approved:${name}:name: is approved.`;
}
