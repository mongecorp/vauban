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
  label: 'Get started',
  path: '/supply/start',
  icon: 'lucideListChecks',
  isExact: false,
};

export const QUESTIONS: readonly RailEntry[] = [
  { label: 'Overview', path: '/supply', icon: 'lucideLayoutDashboard', isExact: true },
  { label: 'Artefacts', path: '/supply/artefacts', icon: 'lucidePackage', isExact: false },
  { label: 'Find affected', path: '/supply/affected', icon: 'lucideCrosshair', isExact: false },
];

export const WORKING_SURFACES: readonly RailEntry[] = [
  {
    label: 'Findings',
    path: '/supply/findings',
    icon: 'lucideTriangleAlert',
    isExact: false,
    count: { of: 'findings', meaning: 'advisories found' },
  },
  { label: 'Policies', path: '/supply/policies', icon: 'lucideScale', isExact: false },
  {
    label: 'Waivers',
    path: '/supply/waivers',
    icon: 'lucideFileCheck',
    isExact: false,
    count: { of: 'expiringWaivers', meaning: 'expiring soon' },
  },
  { label: 'Repositories', path: '/supply/repositories', icon: 'lucideDatabase', isExact: false },
  { label: 'Audit', path: '/supply/audit', icon: 'lucideScrollText', isExact: false },
  { label: 'Settings', path: '/supply/settings', icon: 'lucideSettings', isExact: false },
];
