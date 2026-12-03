const BROWSER_READS_AS_SLASH_OR_DROPS = /[\\\u0000-\u001f\u007f]/;

function decoded(candidate: string): string | undefined {
  try {
    return decodeURIComponent(candidate);
  } catch {
    return undefined;
  }
}

/** Where a sign-in may return: a path of this application, or nothing. */
export function applicationPath(candidate: string | undefined): string | undefined {
  if (!candidate?.startsWith('/') || candidate.startsWith('//')) {
    return undefined;
  }
  const once = decoded(candidate);
  if (once === undefined || BROWSER_READS_AS_SLASH_OR_DROPS.test(once)) {
    return undefined;
  }
  return candidate;
}
