/** A verdict in words, with an icon that repeats it: state is never told by colour alone. */
export interface VerdictSaid {
  readonly said: string;
  readonly icon: string;
}

const verdicts = (): Readonly<Record<string, VerdictSaid>> => ({
  compliant: { said: $localize`:@@verdict.compliant:Compliant`, icon: 'signCheck' },
  'non-compliant': {
    said: $localize`:@@verdict.non-compliant:Non-compliant`,
    icon: 'signCross',
  },
  unevaluable: {
    said: $localize`:@@verdict.unevaluable:Not evaluated — served without a policy check`,
    icon: 'signQuestion',
  },
  'given-up': {
    said: $localize`:@@verdict.given-up:Could not be evaluated`,
    icon: 'signAttention',
  },
  pending: { said: $localize`:@@verdict.pending:Pending`, icon: 'signPending' },
  'judged-by-image': {
    said: $localize`:@@verdict.judged-by-image:Judged image by image`,
    icon: 'lucideLayers',
  },
  attached: {
    said: $localize`:@@verdict.attached:Attached to an image — not judged`,
    icon: 'signAttached',
  },
  'nothing-to-judge': {
    said: $localize`:@@verdict.nothing-to-judge:Nothing to judge — it holds only a pom`,
    icon: 'signDash',
  },
});

const unevaluableReasons = (): Readonly<Record<string, string>> => ({
  'composition-unknown': $localize`:@@unevaluable.composition-unknown:its composition is unknown`,
  'composition-not-recorded': $localize`:@@unevaluable.composition-not-recorded:its composition is not recorded yet`,
  'findings-not-matched': $localize`:@@unevaluable.findings-not-matched:it is not matched against the advisories yet`,
  'attachments-not-read': $localize`:@@unevaluable.attachments-not-read:its signatures and attestations are not read yet`,
  'composition-given-up': $localize`:@@unevaluable.composition-given-up:reading its composition failed`,
  'matching-given-up': $localize`:@@unevaluable.matching-given-up:matching it against the advisories failed`,
  'composition-partial': $localize`:@@unevaluable.composition-partial:its composition was only partly read`,
  'provenance-unverifiable': $localize`:@@unevaluable.provenance-unverifiable:its provenance cannot be verified`,
  'policy-inputs-unavailable': $localize`:@@unevaluable.policy-inputs-unavailable:the policy’s inputs were unavailable`,
});

const chips: Readonly<Record<string, string>> = {
  compliant: 'border-compliant-border bg-compliant-surface text-compliant',
  'non-compliant': 'border-refused-border bg-refused-surface text-refused',
  unevaluable: 'border-dashed border-undetermined-border bg-undetermined-surface text-undetermined',
  'given-up': 'border-dashed border-undetermined-border bg-undetermined-surface text-undetermined',
  pending: 'border-dashed border-undetermined-border bg-undetermined-surface text-undetermined',
};

/** The status surface a verdict's chip is drawn on; none for what was not judged. */
export function verdictChip(verdict: string): string {
  return chips[verdict] ?? '';
}

export function verdictSaid(verdict: string): VerdictSaid {
  return verdicts()[verdict] ?? { said: verdict, icon: 'signQuestion' };
}

/** Why an artefact could not be judged, in words. */
export function unevaluableBecause(reason: string): string {
  return unevaluableReasons()[reason] ?? reason;
}
