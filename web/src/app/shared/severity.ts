const severities = (): Readonly<Record<string, string>> => ({
  low: $localize`:@@severity.low:Low`,
  moderate: $localize`:@@severity.moderate:Moderate`,
  medium: $localize`:@@severity.medium:Medium`,
  high: $localize`:@@severity.high:High`,
  critical: $localize`:@@severity.critical:Critical`,
});

/** A severity in words, as the policy or a feed states it; a word it does not know is said as stated. */
export function severitySaid(severity: string): string {
  return severities()[severity.toLowerCase()] ?? severity;
}
