import { components } from '@contract';

type ProvenanceShortfallView = components['schemas']['ProvenanceShortfallView'];

/** Why a provenance did not count for a rule requiring one, and what clears it. */
export interface ShortfallSaid {
  readonly why: string;
  readonly clears: string;
}

/**
 * The shortfall in words: `trusting` is the repository whose trust judged the provenance,
 * `refusing` the one whose policy requires it.
 */
export function shortfallSaid(
  shortfall: ProvenanceShortfallView,
  trusting: string,
  refusing: string,
): ShortfallSaid | undefined {
  const required = builtAsRequired(shortfall);
  switch (shortfall.shortfall) {
    case 'never-read-for-this-kind':
      return {
        why: $localize`Vauban does not read provenance for this kind of artefact, so a rule requiring one refuses it.`,
        clears: $localize`Only ${refusing}:refusing:’s policy no longer requiring provenance clears it.`,
      };
    case 'none-attached':
    case 'upstream-not-asked':
      return {
        why:
          shortfall.shortfall === 'upstream-not-asked'
            ? $localize`The registry it comes from could not be asked for its provenance.`
            : $localize`No provenance is attached to it.`,
        clears: required
          ? $localize`Attaching a provenance signed by a signer ${trusting}:trusting: trusts${required}:required:, clears it.`
          : $localize`Attaching a provenance signed by a signer ${trusting}:trusting: trusts clears it.`,
      };
    case 'unverified':
      return {
        why: $localize`Its provenance does not verify. ${shortfall.notVerifiedBecause ?? ''}:because:`,
        clears: $localize`Attaching one that verifies, signed by a signer ${trusting}:trusting: trusts${required}:required:, clears it.`,
      };
    case 'signed-by-untrusted':
      return {
        why: $localize`Its provenance is signed only by ${shortfall.signedBy?.identity}:identity:, identity issued by ${shortfall.signedBy?.issuer}:issuer:, a signer ${trusting}:trusting: does not trust.`,
        clears: $localize`Attaching one signed by a signer ${trusting}:trusting: trusts clears it, as does ${trusting}:trusting:’s trust policy naming this signer.`,
      };
    case 'built-elsewhere':
      return {
        why: $localize`Its provenance names the builder ${shortfall.builder}:builder: and the source ${shortfall.source}:source:, where ${refusing}:refusing: requires ${requirement(shortfall)}:requirement:.`,
        clears: $localize`Building it where ${refusing}:refusing: requires, and attaching that provenance, clears it.`,
      };
    default:
      return undefined;
  }
}

/** ", built by … from …" for what the rule requires, or nothing when it requires neither. */
function builtAsRequired({ requiredBuilder, requiredSource }: ProvenanceShortfallView): string {
  if (requiredBuilder && requiredSource) {
    return $localize`, built by ${requiredBuilder}:builder: from ${requiredSource}:source:`;
  }
  if (requiredBuilder) {
    return $localize`, built by ${requiredBuilder}:builder:`;
  }
  if (requiredSource) {
    return $localize`, built from ${requiredSource}:source:`;
  }
  return '';
}

/** The builder and the source the rule requires, whichever it names. */
function requirement({ requiredBuilder, requiredSource }: ProvenanceShortfallView): string {
  if (requiredBuilder && requiredSource) {
    return $localize`the builder ${requiredBuilder}:builder: and the source ${requiredSource}:source:`;
  }
  if (requiredBuilder) {
    return $localize`the builder ${requiredBuilder}:builder:`;
  }
  return $localize`the source ${requiredSource}:source:`;
}
