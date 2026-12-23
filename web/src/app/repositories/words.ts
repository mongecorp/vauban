const kinds = (): Readonly<Record<string, string>> => ({
  local: $localize`:@@repository-kind.local:Local`,
  remote: $localize`:@@repository-kind.remote:Remote`,
  virtual: $localize`:@@repository-kind.virtual:Virtual`,
});

const narrowings = (): Readonly<Record<string, string>> => ({
  local: $localize`of kind local`,
  remote: $localize`of kind remote`,
  virtual: $localize`of kind virtual`,
});

/** A repository's kind in words. */
export function kindSaid(kind: string): string {
  return kinds()[kind] ?? kind;
}

/** A list narrowed to one kind, in words. */
export function ofKind(kind: string): string {
  return narrowings()[kind] ?? kind;
}
