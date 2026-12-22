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
