/** A verdict in words, with an icon that repeats it: state is never told by colour alone. */
export interface VerdictSaid {
  readonly said: string;
  readonly icon: string;
}

const VERDICTS: Readonly<Record<string, VerdictSaid>> = {
  compliant: { said: 'Compliant', icon: 'lucideCircleCheck' },
  'non-compliant': { said: 'Non-compliant', icon: 'lucideCircleX' },
  unevaluable: { said: 'Not evaluated — served without a policy check', icon: 'lucideCircleHelp' },
  pending: { said: 'Pending', icon: 'lucideClock' },
};

const UNEVALUABLE_BECAUSE: Readonly<Record<string, string>> = {
  'composition-unknown': 'its composition is unknown',
  'composition-partial': 'its composition was only partly read',
  'provenance-unverifiable': 'its provenance cannot be verified',
  'policy-inputs-unavailable': 'the policy’s inputs were unavailable',
};

export function verdictSaid(verdict: string): VerdictSaid {
  return VERDICTS[verdict] ?? { said: verdict, icon: 'lucideCircleHelp' };
}

/** Why an artefact could not be judged, in words. */
export function unevaluableBecause(reason: string): string {
  return UNEVALUABLE_BECAUSE[reason] ?? reason;
}
