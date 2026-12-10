/** The rail's entries, in order: three questions, then the working surfaces. */
export interface RailEntry {
  readonly label: string;
  readonly path: string;
  readonly icon: string;
  readonly isExact: boolean;
  /** The frame's count this entry carries, and what it counts. */
  readonly count?: { readonly of: 'findings' | 'expiringWaivers'; readonly meaning: string };
}

/** Pinned above the questions until every step is done. */
export const GET_STARTED: RailEntry = {
  label: $localize`Get started`,
  path: '/supply/start',
  icon: 'lucideListChecks',
  isExact: false,
};

export const QUESTIONS: readonly RailEntry[] = [
  { label: $localize`Overview`, path: '/supply', icon: 'lucideLayoutDashboard', isExact: true },
  { label: $localize`Artefacts`, path: '/supply/artefacts', icon: 'lucidePackage', isExact: false },
  {
    label: $localize`Find affected`,
    path: '/supply/affected',
    icon: 'lucideCrosshair',
    isExact: false,
  },
];

export const WORKING_SURFACES: readonly RailEntry[] = [
  {
    label: $localize`Findings`,
    path: '/supply/findings',
    icon: 'lucideTriangleAlert',
    isExact: false,
    count: { of: 'findings', meaning: $localize`advisories found` },
  },
  { label: $localize`Policies`, path: '/supply/policies', icon: 'lucideScale', isExact: false },
  {
    label: $localize`Waivers`,
    path: '/supply/waivers',
    icon: 'lucideFileCheck',
    isExact: false,
    count: { of: 'expiringWaivers', meaning: $localize`expiring soon` },
  },
  {
    label: $localize`Repositories`,
    path: '/supply/repositories',
    icon: 'lucideDatabase',
    isExact: false,
  },
  { label: $localize`Audit`, path: '/supply/audit', icon: 'lucideScrollText', isExact: false },
  { label: $localize`Settings`, path: '/supply/settings', icon: 'lucideSettings', isExact: false },
];
