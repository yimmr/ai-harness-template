import { chromium, expect, test } from '@playwright/test';

/**
 * Dual-mode UI verification template:
 * - Standard web preview: uses Playwright's `page` against E2E_BASE_URL.
 * - Desktop WebView2 attach: set `CDP_ENDPOINT=http://127.0.0.1:9222` to inspect a live shell.
 */
test('primary view renders with zero runtime console or page errors', async ({ page }) => {
  const cdpEndpoint = process.env.CDP_ENDPOINT;
  const errors: string[] = [];

  if (cdpEndpoint) {
    const browser = await chromium.connectOverCDP(cdpEndpoint);
    try {
      const targetPage = browser.contexts()[0]?.pages()[0];
      expect(targetPage, 'Expected an active WebView page on CDP target').toBeTruthy();
      targetPage.on('pageerror', err => errors.push(`pageerror: ${err.message}`));
      targetPage.on('console', msg => {
        if (msg.type() === 'error') errors.push(`console.error: ${msg.text()}`);
      });
      await expect(targetPage.locator('body')).toBeVisible();
      expect(errors).toEqual([]);
    } finally {
      await browser.close();
    }
    return;
  }

  page.on('pageerror', err => errors.push(`pageerror: ${err.message}`));
  page.on('console', msg => {
    if (msg.type() === 'error') errors.push(`console.error: ${msg.text()}`);
  });

  await page.goto('/');
  await expect(page.locator('body')).toBeVisible();
  expect(errors).toEqual([]);
});
