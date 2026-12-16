/** Who last changed a rule, in words: the name they sign in with, or that they were removed. */
export function authorSaid(name: string | null | undefined): string {
  return name ?? $localize`:@@principal.removed:a removed principal`;
}
