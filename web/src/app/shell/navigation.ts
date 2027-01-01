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
  path: '/start',
  icon: 'lucideListChecks',
  isExact: false,
};

export const QUESTIONS: readonly RailEntry[] = [
  { label: $localize`Overview`, path: '/', icon: 'lucideLayoutDashboard', isExact: true },
  { label: $localize`Artefacts`, path: '/artefacts', icon: 'lucidePackage', isExact: false },
  {
    label: $localize`Find affected`,
    path: '/affected',
    icon: 'lucideCrosshair',
    isExact: false,
  },
];

export const WORKING_SURFACES: readonly RailEntry[] = [
  {
    label: $localize`Findings`,
    path: '/findings',
    icon: 'lucideTriangleAlert',
    isExact: false,
    count: { of: 'findings', meaning: $localize`advisories found` },
  },
  {
    label: $localize`Advisories`,
    path: '/advisories',
    icon: 'lucideShieldAlert',
    isExact: false,
  },
  { label: $localize`Policies`, path: '/policies', icon: 'lucideScale', isExact: false },
  {
    label: $localize`Waivers`,
    path: '/waivers',
    icon: 'lucideFileCheck',
    isExact: false,
    count: { of: 'expiringWaivers', meaning: $localize`expiring soon` },
  },
  {
    label: $localize`Repositories`,
    path: '/repositories',
    icon: 'lucideDatabase',
    isExact: false,
  },
  { label: $localize`Audit`, path: '/audit', icon: 'lucideScrollText', isExact: false },
  { label: $localize`Settings`, path: '/settings', icon: 'lucideSettings', isExact: false },
];
