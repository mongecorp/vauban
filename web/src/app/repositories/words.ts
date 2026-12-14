const kinds = (): Readonly<Record<string, string>> => ({
  local: $localize`:@@repository-kind.local:Local`,
  remote: $localize`:@@repository-kind.remote:Remote`,
  virtual: $localize`:@@repository-kind.virtual:Virtual`,
});

const ecosystems = (): Readonly<Record<string, string>> => ({
  oci: $localize`:@@ecosystem.oci:OCI`,
});

/** A repository's kind in words. */
export function kindSaid(kind: string): string {
  return kinds()[kind] ?? kind;
}

/** An ecosystem in words. */
export function ecosystemSaid(ecosystem: string): string {
  return ecosystems()[ecosystem] ?? ecosystem;
}
