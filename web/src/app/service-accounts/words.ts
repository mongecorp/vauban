/** What leaving asks while a token issued to the service account `account` is shown once. */
export function issuedTokenLeavingQuestion(account: string, token: string): string {
  return $localize`Leave? The token ${token}:token: of ${account}:account: is shown only here, and leaving loses it.`;
}

/** What a token of `account` reaches when nothing narrows it. */
export function everythingGrantedTo(account: string): string {
  return $localize`everything ${account}:account: is granted`;
}

export function issueTokenSaid(account: string): string {
  return $localize`Issue a token to ${account}:account:`;
}

export function tokenSaid(name: string): string {
  return $localize`the token ${name}:name:`;
}
