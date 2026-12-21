import { defineConfig, devices } from '@playwright/test';
import base from './playwright.config';
import { SIGNED_IN } from './e2e/principal';

const DESKTOP = { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 900 } };

/** What a screen reader is told, against a fresh install: run by `just screen-reader`. */
export default defineConfig({
  ...base,
  testDir: './e2e',
  testIgnore: undefined,
  fullyParallel: false,
  workers: 1,
  retries: 0,
  snapshotPathTemplate: '{testDir}/{testFileDir}/{testFileName}-snapshots/{arg}{ext}',
  projects: [
    { name: 'signed-in', testMatch: 'signed-in.setup.ts' },
    // Every screen as the install is before any journey pushes to it, then the journeys.
    {
      name: 'screens',
      dependencies: ['signed-in'],
      testMatch: 'screen-reader/screens.spec.ts',
      use: { ...DESKTOP, storageState: SIGNED_IN },
    },
    {
      name: 'journeys',
      dependencies: ['screens'],
      testMatch: 'screen-reader/journeys.spec.ts',
      use: { ...DESKTOP, storageState: SIGNED_IN, bypassCSP: true },
    },
  ],
});
