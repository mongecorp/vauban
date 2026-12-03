import { defineConfig, devices } from '@playwright/test';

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
    { name: 'desktop', use: { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 900 } } },
    { name: 'narrow', use: { ...devices['Desktop Chrome'], viewport: { width: 1024, height: 800 } } },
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
