const MINUTE = 60;
const HOUR = 60 * MINUTE;
const TWO_DAYS = 48 * HOUR;

/** An age in the largest unit that keeps it readable: seconds, minutes, hours, then days. */
export function spoken(seconds: number): string {
  if (seconds < MINUTE) {
    return $localize`${seconds}:seconds: s`;
  }
  if (seconds < HOUR) {
    return $localize`${Math.floor(seconds / MINUTE)}:minutes: min`;
  }
  if (seconds < TWO_DAYS) {
    return $localize`${Math.floor(seconds / HOUR)}:hours: h`;
  }
  return $localize`${Math.floor(seconds / (24 * HOUR))}:days: d`;
}
