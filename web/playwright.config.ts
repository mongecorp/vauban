import { defineConfig, devices } from '@playwright/test';
import { SIGNED_IN } from './e2e/principal';

const PORT = 4200;
const BASE_URL = process.env.VAUBAN_URL ?? `http://localhost:${PORT}`;

export default defineConfig({
  testDir: './e2e',
  testIgnore: 'provider/**',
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
      use: {
        ...devices['Desktop Chrome'],
        viewport: { width: 1280, height: 900 },
        storageState: SIGNED_IN,
      },
    },
    {
      name: 'narrow',
      dependencies: ['signed-in'],
      use: {
        ...devices['Desktop Chrome'],
        viewport: { width: 1024, height: 800 },
        storageState: SIGNED_IN,
      },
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
