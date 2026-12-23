import { components } from '@contract';

type ComparisonView = components['schemas']['ComparisonView'];

/** The comparison, when some of its components were not compared with any advisory. */
export function isPartlyUncompared(
  comparison: ComparisonView | null | undefined,
): comparison is ComparisonView {
  return !!comparison && comparison.uncompared > 0;
}

/** What Vauban holds no advisories for, joined as the locale joins a list; none where it names none. */
function systemsSaid(comparison: ComparisonView, locale: string): string | undefined {
  if (comparison.uncomparedSystems.length === 0) {
    return undefined;
  }
  return new Intl.ListFormat(locale, { type: 'conjunction' }).format(comparison.uncomparedSystems);
}

/** Why there is no finding: none compared, or no advisory among those compared and the others not. */
export function noFindingSaid(comparison: ComparisonView, locale: string): string {
  const { components: total, uncompared } = comparison;
  const systems = systemsSaid(comparison, locale);
  if (uncompared >= total) {
    return noneComparedSaid(total, systems);
  }
  const compared = total - uncompared;
  const noneAffects =
    compared === 1
      ? $localize`No known advisory affects the one component compared.`
      : $localize`No known advisory affects the ${compared}:compared: components compared.`;
  return $localize`${noneAffects}:noneAffects: ${othersSaid(uncompared, systems)}:others:`;
}

function noneComparedSaid(total: number, systems: string | undefined): string {
  if (total === 1) {
    return systems
      ? $localize`Its one component was not compared with any advisory\: Vauban holds none for ${systems}:systems:.`
      : $localize`Its one component was not compared with any advisory.`;
  }
  return systems
    ? $localize`None of its ${total}:total: components was compared with an advisory\: Vauban holds none for ${systems}:systems:.`
    : $localize`None of its ${total}:total: components was compared with an advisory.`;
}

function othersSaid(uncompared: number, systems: string | undefined): string {
  if (uncompared === 1) {
    return systems
      ? $localize`The other one was not compared with any advisory\: Vauban holds none for ${systems}:systems:.`
      : $localize`The other one was not compared with any advisory.`;
  }
  return systems
    ? $localize`The other ${uncompared}:uncompared: were not compared with any advisory\: Vauban holds none for ${systems}:systems:.`
    : $localize`The other ${uncompared}:uncompared: were not compared with any advisory.`;
}

/** How many were not compared, beside the findings. */
export function uncomparedSaid(comparison: ComparisonView, locale: string): string {
  const { components: total, uncompared } = comparison;
  const systems = systemsSaid(comparison, locale);
  if (uncompared === 1) {
    return systems
      ? $localize`1 of its ${total}:total: components was not compared with any advisory\: Vauban holds none for ${systems}:systems:.`
      : $localize`1 of its ${total}:total: components was not compared with any advisory.`;
  }
  return systems
    ? $localize`${uncompared}:uncompared: of its ${total}:total: components were not compared with any advisory\: Vauban holds none for ${systems}:systems:.`
    : $localize`${uncompared}:uncompared: of its ${total}:total: components were not compared with any advisory.`;
}

/** The same count beside a verdict, without the names. */
export function uncomparedBesideVerdict(comparison: ComparisonView): string {
  const { components: total, uncompared } = comparison;
  if (total === 1) {
    return $localize`Its one component not compared with any advisory.`;
  }
  if (uncompared >= total) {
    return $localize`None of its ${total}:total: components compared with an advisory.`;
  }
  return $localize`${uncompared}:uncompared: of its ${total}:total: components not compared with any advisory.`;
}
