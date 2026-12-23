import { components } from '@contract';

type ComparisonView = components['schemas']['ComparisonView'];

/** The comparison, when some of its components were not compared with any advisory. */
export function isPartlyUncompared(
  comparison: ComparisonView | null | undefined,
): comparison is ComparisonView {
  return !!comparison && comparison.uncompared > 0;
}

/** What Vauban holds no advisories for, said after a colon; nothing where it names none. */
export function heldNoneFor(comparison: ComparisonView, locale: string): string {
  if (comparison.uncomparedSystems.length === 0) {
    return '.';
  }
  const systems = new Intl.ListFormat(locale, { type: 'conjunction' }).format(
    comparison.uncomparedSystems,
  );
  return $localize`\: Vauban holds none for ${systems}:systems:.`;
}

/** Why there is no finding: none compared, or no advisory among those compared and the others not. */
export function noFindingSaid(comparison: ComparisonView, locale: string): string {
  const { components: total, uncompared } = comparison;
  const reason = heldNoneFor(comparison, locale);
  if (uncompared >= total) {
    return total === 1
      ? $localize`Its one component was not compared with any advisory${reason}:reason:`
      : $localize`None of its ${total}:total: components was compared with an advisory${reason}:reason:`;
  }
  const compared = total - uncompared;
  const noneAffects =
    compared === 1
      ? $localize`No known advisory affects the one component compared.`
      : $localize`No known advisory affects the ${compared}:compared: components compared.`;
  const others =
    uncompared === 1
      ? $localize`The other one was not compared with any advisory${reason}:reason:`
      : $localize`The other ${uncompared}:uncompared: were not compared with any advisory${reason}:reason:`;
  return $localize`${noneAffects}:noneAffects: ${others}:others:`;
}

/** How many were not compared, beside the findings. */
export function uncomparedSaid(comparison: ComparisonView, locale: string): string {
  const { components: total, uncompared } = comparison;
  const reason = heldNoneFor(comparison, locale);
  return uncompared === 1
    ? $localize`1 of its ${total}:total: components was not compared with any advisory${reason}:reason:`
    : $localize`${uncompared}:uncompared: of its ${total}:total: components were not compared with any advisory${reason}:reason:`;
}

/** The same count beside a verdict, without the names. */
export function uncomparedBesideVerdict(comparison: ComparisonView): string {
  return $localize`${comparison.uncompared}:uncompared: of its ${comparison.components}:total: components not compared with any advisory.`;
}
