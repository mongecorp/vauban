/** What leaving asks while the token `name` is shown once. */
export function tokenLeavingQuestion(name: string): string {
  return $localize`:@@leave.token:Leave? The token ${name}:name: is shown only here, and leaving loses it.`;
}
