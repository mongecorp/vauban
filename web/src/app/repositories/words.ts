const kinds = (): Readonly<Record<string, string>> => ({
  local: $localize`:@@repository-kind.local:Local`,
  remote: $localize`:@@repository-kind.remote:Remote`,
  virtual: $localize`:@@repository-kind.virtual:Virtual`,
});

/** A repository's kind in words. */
export function kindSaid(kind: string): string {
  return kinds()[kind] ?? kind;
}
