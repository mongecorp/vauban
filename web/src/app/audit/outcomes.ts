const outcomes = (): Readonly<Record<string, string>> => ({
  permitted: $localize`:@@audit-outcome.permitted:Permitted`,
  denied: $localize`:@@audit-outcome.denied:Denied`,
});

/** How a recorded decision ended, in one word. */
export function outcomeSaid(outcome: string): string {
  return outcomes()[outcome] ?? outcome;
}

const outcomesFiltered = (): Readonly<Record<string, string>> => ({
  permitted: $localize`:@@audit-outcome-filtered.permitted:permitted`,
  denied: $localize`:@@audit-outcome-filtered.denied:denied`,
});

/** An outcome as a statement of the filters says it, mid-sentence. */
export function outcomeFiltered(outcome: string): string {
  return outcomesFiltered()[outcome] ?? outcome;
}
