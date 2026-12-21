import { defineConfig, devices } from '@playwright/test';
import { SIGNED_IN } from './e2e/principal';

const PORT = 4200;
const BASE_URL = process.env.VAUBAN_URL ?? `http://localhost:${PORT}`;

const DESKTOP = { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 900 } };
const NARROW = { ...devices['Desktop Chrome'], viewport: { width: 1024, height: 800 } };

export default defineConfig({
  testDir: './e2e',
  testIgnore: ['provider/**', 'served/**', 'scenarios/**', 'screen-reader/**'],
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['github'], ['html']] : 'list',
  use: {
    baseURL: BASE_URL,
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
  },
  projects: [
    { name: 'signed-in', testMatch: 'signed-in.setup.ts' },
    {
      name: 'desktop',
      dependencies: ['signed-in'],
      testIgnore: ['provider/**', 'required/**', 'served/**', 'scenarios/**', 'screen-reader/**'],
      use: { ...DESKTOP, storageState: SIGNED_IN },
    },
    {
      name: 'narrow',
      dependencies: ['signed-in'],
      testIgnore: ['provider/**', 'required/**', 'served/**', 'scenarios/**', 'screen-reader/**'],
      use: { ...NARROW, storageState: SIGNED_IN },
    },
    // A second factor required of every principal changes what the bootstrap principal's own
    // sign-in meets, so these run once the others are done, and the teardown undoes it.
    {
      name: 'require-second-factors',
      dependencies: ['desktop', 'narrow'],
      testMatch: 'required/require.setup.ts',
      teardown: 'leave-second-factors-to-each',
    },
    { name: 'leave-second-factors-to-each', testMatch: 'required/leave.teardown.ts' },
    {
      name: 'required-desktop',
      dependencies: ['require-second-factors'],
      testMatch: 'required/**/*.spec.ts',
      use: DESKTOP,
    },
    {
      name: 'required-narrow',
      dependencies: ['require-second-factors'],
      testMatch: 'required/**/*.spec.ts',
      use: NARROW,
    },
  ],
  webServer: process.env.VAUBAN_URL
    ? undefined
    : {
        command: `pnpm start --port ${PORT}`,
        url: BASE_URL,
        reuseExistingServer: !process.env.CI,
        timeout: 180_000,
      },
});
