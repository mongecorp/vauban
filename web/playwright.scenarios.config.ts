import { defineConfig, devices } from '@playwright/test';
import base from './playwright.config';

/** What a person does, against the images: run by `just scenarios`, signed in for real. */
export default defineConfig({
  ...base,
  testDir: './e2e/scenarios',
  testIgnore: undefined,
  fullyParallel: false,
  workers: 1,
  projects: [
    {
      name: 'desktop',
      use: { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 900 } },
    },
  ],
  webServer: undefined,
});
