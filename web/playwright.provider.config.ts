import { defineConfig, devices } from '@playwright/test';
import base from './playwright.config';

/** The provider sign-in journey: run by `just provider-journey`, which starts serve and Dex. */
export default defineConfig({
  ...base,
  testDir: './e2e/provider',
  testIgnore: undefined,
  projects: [{ name: 'desktop', use: { ...devices['Desktop Chrome'] } }],
});
