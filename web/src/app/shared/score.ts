import { formatNumber } from '@angular/common';

/** The CVSS base score an advisory states, or that it states none; nothing while it is not read. */
export function scoreSaid(
  score: number | null | undefined,
  isScoreStated: boolean | null | undefined,
  locale: string,
): string | undefined {
  if (score != null) {
    return $localize`:@@score.stated:CVSS base score ${formatNumber(score, locale, '1.1-1')}:score:`;
  }
  return isScoreStated === false ? $localize`:@@score.none:No CVSS base score stated` : undefined;
}
