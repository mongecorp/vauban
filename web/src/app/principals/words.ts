import { components } from '@contract';

type HeldAccessView = components['schemas']['HeldAccessView'];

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

export function approveSaid(name: string): string {
  return $localize`:@@sign-up-request.approve:Approve ${name}:name:`;
}

export function declineSaid(name: string): string {
  return $localize`:@@sign-up-request.decline:Decline ${name}:name:`;
}

export function resetFactorsSaid(name: string): string {
  return $localize`:@@principal.reset-factors:Reset second factors of ${name}:name:`;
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
