import { defineConfig } from '@playwright/test';

const baseURL = process.env.E2E_BASE_URL ?? 'http://127.0.0.1:4173';

export default defineConfig({
  testDir: './tests/e2e',
  timeout: 30_000,
  retries: process.env.CI ? 1 : 0,
  reporter: [['list'], ['html', { open: 'never', outputFolder: '.cache/playwright-report' }]],
  use: {
    baseURL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  webServer: process.env.CDP_ENDPOINT || process.env.E2E_SKIP_SERVER
    ? undefined
    : {
        command: 'pnpm dev --port 4173',
        url: baseURL,
        reuseExistingServer: true,
        timeout: 60_000,
      },
});
