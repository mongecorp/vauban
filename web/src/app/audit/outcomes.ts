const outcomes = (): Readonly<Record<string, string>> => ({
  permitted: $localize`:@@audit-outcome.permitted:Permitted`,
  denied: $localize`:@@audit-outcome.denied:Denied`,
});

/** How a recorded decision ended, in one word. */
export function outcomeSaid(outcome: string): string {
  return outcomes()[outcome] ?? outcome;
}
