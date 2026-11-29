/** The rail's entries, in the order of UX §4.1–§4.2: three questions, then the working surfaces. */
export interface RailEntry {
  readonly label: string;
  readonly path: string;
  readonly icon: string;
  readonly isExact: boolean;
}

export const QUESTIONS: readonly RailEntry[] = [
  { label: 'Overview', path: '/supply', icon: 'lucideLayoutDashboard', isExact: true },
  { label: 'Artefacts', path: '/supply/artefacts', icon: 'lucidePackage', isExact: false },
  { label: 'Find affected', path: '/supply/affected', icon: 'lucideCrosshair', isExact: false },
];

export const WORKING_SURFACES: readonly RailEntry[] = [
  { label: 'Findings', path: '/supply/findings', icon: 'lucideTriangleAlert', isExact: false },
  { label: 'Policies', path: '/supply/policies', icon: 'lucideScale', isExact: false },
  { label: 'Waivers', path: '/supply/waivers', icon: 'lucideFileCheck', isExact: false },
  { label: 'Repositories', path: '/supply/repositories', icon: 'lucideDatabase', isExact: false },
  { label: 'Audit', path: '/supply/audit', icon: 'lucideScrollText', isExact: false },
  { label: 'Settings', path: '/supply/settings', icon: 'lucideSettings', isExact: false },
];
