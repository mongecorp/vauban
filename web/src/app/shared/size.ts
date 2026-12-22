/** The binary units a size is said in, largest first. */
export const SIZE_UNITS = [
  { symbol: 'TiB', bytes: 1024 ** 4 },
  { symbol: 'GiB', bytes: 1024 ** 3 },
  { symbol: 'MiB', bytes: 1024 ** 2 },
  { symbol: 'KiB', bytes: 1024 },
] as const;

export type SizeUnit = (typeof SIZE_UNITS)[number];

/** `bytes` in the largest unit it fills, as a limit is said: 256 MiB. */
export function limitSaid(bytes: number): string {
  const unit = SIZE_UNITS.find((each) => bytes >= each.bytes);
  return unit
    ? $localize`${Number((bytes / unit.bytes).toFixed(1))}:amount: ${unit.symbol}:unit:`
    : $localize`${bytes}:amount: B`;
}
