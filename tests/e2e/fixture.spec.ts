import { expect, test, type Page } from '@playwright/test';

const STORAGE_KEY = 'ai-harness.fixture.settings.v1';

function attachRuntimeErrorCollector(page: Page): string[] {
  const errors: string[] = [];
  page.on('pageerror', (err) => {
    errors.push(`pageerror: ${err.message}`);
  });
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      errors.push(`console.error: ${msg.text()}`);
    }
  });
  return errors;
}

test.beforeEach(async ({}, testInfo) => {
  testInfo.annotations.push({ type: 'scope', description: 'reference-fixture' });
});

test('renders reference fixture with scope marker and zero runtime errors', async ({ page }) => {
  const errors = attachRuntimeErrorCollector(page);
  await page.goto('/');

  const panel = page.getByTestId('settings-panel');
  await expect(panel).toBeVisible();
  await expect(panel).toHaveAttribute('data-scope', 'reference-fixture');
  await expect(page.getByTestId('scope-badge')).toHaveText('scope: reference-fixture');
  await expect(page.getByTestId('workspace-name-input')).toHaveAttribute('aria-invalid', 'false');
  await expect(page.getByTestId('api-endpoint-input')).toHaveAttribute('aria-invalid', 'false');
  await expect(page.getByTestId('max-turns-input')).toHaveAttribute('aria-invalid', 'false');
  await expect(page.getByTestId('trigger-error-btn')).toBeVisible();

  expect(errors).toEqual([]);
});

test('blocks invalid form inputs, announces validation errors, and prevents persistence', async ({ page }) => {
  const errors = attachRuntimeErrorCollector(page);
  await page.goto('/');
  await page.evaluate((key) => window.localStorage.removeItem(key), STORAGE_KEY);

  const workspaceInput = page.getByTestId('workspace-name-input');
  const endpointInput = page.getByTestId('api-endpoint-input');
  const maxTurnsInput = page.getByTestId('max-turns-input');

  await workspaceInput.fill('x');
  await endpointInput.fill('ftp://invalid-endpoint');
  await maxTurnsInput.fill('999');
  await page.getByTestId('save-btn').click();

  await expect(page.getByTestId('form-status')).toBeVisible();
  await expect(page.getByTestId('form-status')).toContainText('validation errors');

  await expect(workspaceInput).toHaveAttribute('aria-invalid', 'true');
  await expect(workspaceInput).toBeFocused();
  await expect(page.getByTestId('workspace-name-error')).toBeVisible();
  await expect(endpointInput).toHaveAttribute('aria-invalid', 'true');
  await expect(page.getByTestId('api-endpoint-error')).toBeVisible();
  await expect(maxTurnsInput).toHaveAttribute('aria-invalid', 'true');
  await expect(page.getByTestId('max-turns-error')).toBeVisible();

  const stored = await page.evaluate((key) => window.localStorage.getItem(key), STORAGE_KEY);
  expect(stored).toBeNull();
  expect(errors).toEqual([]);
});

test('persists valid settings across page reload and clears on reset', async ({ page }) => {
  const errors = attachRuntimeErrorCollector(page);
  await page.goto('/');

  await page.getByTestId('workspace-name-input').fill('harness-core');
  await page.getByTestId('api-endpoint-input').fill('https://gateway.example.local/v1');
  await page.getByTestId('max-turns-input').fill('24');
  await page.getByTestId('theme-mode-select').selectOption('dark');
  await page.getByTestId('telemetry-checkbox').uncheck();
  await page.getByTestId('save-btn').click();

  await expect(page.getByTestId('form-status')).toHaveText('Settings saved locally.');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');

  await page.reload();

  await expect(page.getByTestId('workspace-name-input')).toHaveValue('harness-core');
  await expect(page.getByTestId('api-endpoint-input')).toHaveValue('https://gateway.example.local/v1');
  await expect(page.getByTestId('max-turns-input')).toHaveValue('24');
  await expect(page.getByTestId('theme-mode-select')).toHaveValue('dark');
  await expect(page.getByTestId('telemetry-checkbox')).not.toBeChecked();
  await expect(page.getByTestId('persisted-summary')).toContainText('Persisted: harness-core (dark, turns=24)');

  await page.getByTestId('reset-btn').click();
  await page.reload();

  await expect(page.getByTestId('workspace-name-input')).toHaveValue('ai-harness-demo');
  await expect(page.getByTestId('persisted-summary')).toContainText('No saved overrides yet');
  const cleared = await page.evaluate((key) => window.localStorage.getItem(key), STORAGE_KEY);
  expect(cleared).toBeNull();
  expect(errors).toEqual([]);
});

test('maintains non-zero bounding box and zero horizontal overflow across viewports', async ({ page }) => {
  const errors = attachRuntimeErrorCollector(page);
  const viewports = [
    { width: 1280, height: 720 },
    { width: 375, height: 667 },
  ];

  for (const viewport of viewports) {
    await page.setViewportSize(viewport);
    await page.goto('/');

    const panel = page.getByTestId('settings-panel');
    const saveBtn = page.getByTestId('save-btn');
    const panelBox = await panel.boundingBox();
    const saveBox = await saveBtn.boundingBox();

    expect(panelBox, `Expected non-null panel bounding box at ${viewport.width}x${viewport.height}`).not.toBeNull();
    expect(panelBox!.width).toBeGreaterThan(0);
    expect(panelBox!.height).toBeGreaterThan(0);
    expect(panelBox!.x).toBeGreaterThanOrEqual(0);
    expect(panelBox!.x + panelBox!.width).toBeLessThanOrEqual(viewport.width);

    expect(saveBox, `Expected non-null submit button bounding box at ${viewport.width}x${viewport.height}`).not.toBeNull();
    expect(saveBox!.width).toBeGreaterThan(0);
    expect(saveBox!.height).toBeGreaterThanOrEqual(48);
    expect(saveBox!.x + saveBox!.width).toBeLessThanOrEqual(viewport.width);

    const overflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }));
    expect(overflow.scrollWidth).toBeLessThanOrEqual(overflow.innerWidth);
  }

  expect(errors).toEqual([]);
});

if (process.env.E2E_VISUAL_CHECK === '1') {
  test('matches visual snapshot baseline when E2E_VISUAL_CHECK=1', async ({ page }) => {
    const errors = attachRuntimeErrorCollector(page);
    await page.setViewportSize({ width: 1280, height: 720 });
    await page.goto('/');
    await expect(page.getByTestId('settings-panel')).toBeVisible();
    await expect(page).toHaveScreenshot('reference-fixture-settings.png', { fullPage: true });
    expect(errors).toEqual([]);
  });
}
