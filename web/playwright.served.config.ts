import { defineConfig, devices } from '@playwright/test';
import base from './playwright.config';

/** The shell as the vauban-web image serves it: run by `just web-check`, against that image. */
export default defineConfig({
  ...base,
  testDir: './e2e/served',
  testIgnore: undefined,
  projects: [{ name: 'desktop', use: { ...devices['Desktop Chrome'] } }],
});
