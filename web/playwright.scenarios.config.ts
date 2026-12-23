import { defineConfig, devices } from '@playwright/test';
import base from './playwright.config';

const DESKTOP = { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 900 } };
const FRESH_INSTALL =
  /(get-started|push-and-pull|rail-count|service-account-granted-nothing)\.spec\.ts$/;
/** Where `tests/scenarios/run.sh` reads each attempt's outcome, to show the logs of those that failed. */
const RESULTS = process.env['SCENARIO_RESULTS'];
const REPORTED =
  typeof base.reporter === 'string' ? [[base.reporter] as const] : (base.reporter ?? []);

/** What a person does, against the images: run by `just scenarios`, signed in for real. */
export default defineConfig({
  ...base,
  testDir: './e2e/scenarios',
  testIgnore: undefined,
  fullyParallel: false,
  workers: 1,
  reporter: RESULTS ? [...REPORTED, ['json', { outputFile: RESULTS }]] : base.reporter,
  projects: [
    // Get started shows a step's instructions only until it is done: what walks it runs first,
    // on the install as it was installed. A service account reaches nothing only until a scenario
    // declares a repository anyone may read.
    // A retry would meet the install the first attempt changed, never a fresh one.
    { name: 'fresh install', testMatch: FRESH_INSTALL, retries: 0, use: DESKTOP },
    {
      name: 'desktop',
      dependencies: ['fresh install'],
      testIgnore: FRESH_INSTALL,
      use: DESKTOP,
    },
  ],
  webServer: undefined,
});
