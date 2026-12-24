/** What to say of a finding known from `feed`, which is no longer synced. */
export function noLongerSyncedSaid(feed: string): string {
  return $localize`Known from ${feed}:feed:, a feed no longer synced: it still counts in the verdict, and nothing updates it.`;
}
