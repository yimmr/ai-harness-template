import fs from 'node:fs';
import path from 'node:path';
import { chromium, expect, test, type Browser, type Page } from '@playwright/test';

interface WebviewProfileConfig {
  enabled?: boolean;
  cdpPort?: number;
  cdpEndpoint?: string;
  requiredPaths?: string[];
  expectedUrlPattern?: string;
  expectedTitle?: string;
  rootSelector?: string;
  versionSelector?: string;
  expectedVersion?: string;
  artifactsDir?: string;
  evidenceFile?: string;
}

const DEFAULT_ROOT_SELECTOR = '#app, #root, main, [data-app-root]';
const DEFAULT_VERSION_SELECTOR = '[data-app-version], meta[name="app-version"], [data-testid="app-version"]';
const ALLOWED_CDP_PROTOCOLS = new Set(['http:', 'https:', 'app:', 'tauri:', 'file:']);

function loadWebviewProfile(): WebviewProfileConfig {
  const candidates = [
    path.resolve(process.cwd(), 'harness.config.json'),
    path.resolve(__dirname, '../../harness.config.json'),
  ];
  for (const candidate of candidates) {
    try {
      if (!fs.existsSync(candidate)) continue;
      const parsed = JSON.parse(fs.readFileSync(candidate, 'utf-8')) as {
        profiles?: { webview?: WebviewProfileConfig };
      };
      if (parsed.profiles?.webview) {
        return parsed.profiles.webview;
      }
    } catch {
      // Ignore malformed config and fall back to env/defaults.
    }
  }
  return {};
}

function isForbiddenCdpUrl(rawUrl: string): boolean {
  const url = rawUrl.trim();
  if (!url) return true;
  const lower = url.toLowerCase();
  if (lower === 'about:blank' || lower.startsWith('about:')) return true;
  const forbiddenPrefixes = [
    'chrome-error://',
    'edge-error://',
    'devtools://',
    'chrome://',
    'edge://',
    'chrome-extension://',
  ];
  if (forbiddenPrefixes.some((prefix) => lower.startsWith(prefix))) return true;
  if (lower.startsWith('data:text/html') && lower.includes('chromewebdata')) return true;
  return false;
}

function isErrorTitle(title: string): boolean {
  const lower = title.trim().toLowerCase();
  if (!lower) return true;
  if (lower === 'about:blank' || lower === 'error') return true;
  const errorFragments = [
    '404',
    'not found',
    'this site can’t be reached',
    "this site can't be reached",
    'webpage not available',
    'problem loading page',
    'err_connection_refused',
    'err_name_not_resolved',
    'err_file_not_found',
  ];
  return errorFragments.some((fragment) => lower.includes(fragment));
}

function normalizePath(pathname: string, protocol: string): string {
  if (!pathname) return '/';
  if (protocol === 'file:' && pathname.toLowerCase().endsWith('/index.html')) {
    return '/';
  }
  if (pathname === '/index.html') return '/';
  return pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname;
}

function resolveRequiredPaths(profile: WebviewProfileConfig): string[] {
  const envPaths = process.env.CDP_REQUIRED_PATHS;
  if (envPaths !== undefined) {
    return envPaths
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);
  }
  if (Array.isArray(profile.requiredPaths)) {
    return profile.requiredPaths.map((item) => String(item).trim()).filter(Boolean);
  }
  return ['/'];
}

function selectCdpTargetPage(browser: Browser, expectedUrlPattern: string): Page | undefined {
  const allPages = browser.contexts().flatMap((ctx) => ctx.pages());
  if (allPages.length === 0) return undefined;

  const nonForbidden = allPages.filter((candidate) => !isForbiddenCdpUrl(candidate.url()));
  if (expectedUrlPattern) {
    const matcher = new RegExp(expectedUrlPattern);
    const matched = nonForbidden.find((candidate) => matcher.test(candidate.url()));
    if (matched) return matched;
  }
  return nonForbidden[0] ?? allPages[0];
}

function attachRuntimeErrorListeners(targetPage: Page, errors: string[]): void {
  targetPage.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`));
  targetPage.on('console', (msg) => {
    if (msg.type() === 'error') errors.push(`console.error: ${msg.text()}`);
  });
}

/**
 * Dual-mode UI verification template:
 * - Reference fixture / Web preview: uses Playwright's `page` against E2E_BASE_URL.
 * - Desktop WebView2 attach: set `CDP_ENDPOINT=http://127.0.0.1:9222` to inspect a live shell.
 */
test('primary view renders with zero runtime console or page errors', async ({ page }, testInfo) => {
  const cdpEndpoint = process.env.CDP_ENDPOINT;
  const isFixtureMode = process.env.E2E_MODE === 'fixture';
  const errors: string[] = [];

  testInfo.annotations.push({
    type: 'scope',
    description: isFixtureMode ? 'reference-fixture' : cdpEndpoint ? 'webview-cdp' : 'app',
  });

  if (cdpEndpoint) {
    const webviewProfile = loadWebviewProfile();
    const expectedUrlPattern =
      process.env.CDP_EXPECTED_URL ?? String(webviewProfile.expectedUrlPattern ?? '');
    const expectedTitle =
      process.env.CDP_EXPECTED_TITLE ?? String(webviewProfile.expectedTitle ?? '');
    const rootSelector =
      process.env.CDP_ROOT_SELECTOR ?? (String(webviewProfile.rootSelector ?? '') || DEFAULT_ROOT_SELECTOR);
    const versionSelector =
      process.env.CDP_VERSION_SELECTOR ??
      (String(webviewProfile.versionSelector ?? '') || DEFAULT_VERSION_SELECTOR);
    const expectedVersion =
      process.env.CDP_EXPECTED_VERSION ?? String(webviewProfile.expectedVersion ?? '');
    const requiredPaths = resolveRequiredPaths(webviewProfile);
    const taskId = process.env.HARNESS_TASK_ID || process.env.TASK_ID || '';

    const browser = await chromium.connectOverCDP(cdpEndpoint);
    let targetPage: Page | undefined;
    let tracingMode: 'none' | 'chunk' | 'full' = 'none';
    let resolvedUrl = '';
    let resolvedVersion = '';

    try {
      targetPage = selectCdpTargetPage(browser, expectedUrlPattern);
      expect(targetPage, 'Expected an active WebView page on CDP target').toBeTruthy();
      const activePage = targetPage!;
      const targetContext = activePage.context();

      attachRuntimeErrorListeners(activePage, errors);

      try {
        await targetContext.tracing.start({ screenshots: true, snapshots: true });
        tracingMode = 'full';
      } catch {
        try {
          await targetContext.tracing.startChunk({ title: 'webview-cdp' });
          tracingMode = 'chunk';
        } catch {
          // Some CDP contexts restrict tracing; continue with screenshot evidence.
        }
      }

      // 1. Strictly reject blank, devtools, internal, or error CDP pages.
      resolvedUrl = activePage.url();
      expect(
        isForbiddenCdpUrl(resolvedUrl),
        `Refusing blank, internal, or error CDP page URL: "${resolvedUrl}"`,
      ).toBe(false);

      let parsedUrl: URL;
      try {
        parsedUrl = new URL(resolvedUrl);
      } catch {
        throw new Error(`Invalid CDP target URL: "${resolvedUrl}"`);
      }
      expect(
        ALLOWED_CDP_PROTOCOLS.has(parsedUrl.protocol),
        `Unsupported CDP target URL protocol "${parsedUrl.protocol}" for "${resolvedUrl}"`,
      ).toBe(true);

      if (expectedUrlPattern) {
        expect(
          resolvedUrl,
          `CDP target URL "${resolvedUrl}" did not match "${expectedUrlPattern}"`,
        ).toMatch(new RegExp(expectedUrlPattern));
      }

      if (requiredPaths.length > 0) {
        const normalizedActual = normalizePath(parsedUrl.pathname, parsedUrl.protocol);
        const normalizedAllowed = requiredPaths.map((item) => normalizePath(item, parsedUrl.protocol));
        expect(
          normalizedAllowed.includes(normalizedActual),
          `CDP target pathname "${parsedUrl.pathname}" not in requiredPaths [${requiredPaths.join(', ')}]`,
        ).toBe(true);
      }

      // 2. Enforce non-empty, non-error window title (and expectedTitle when configured).
      const pageTitle = (await activePage.title()).trim();
      expect(isErrorTitle(pageTitle), `Invalid or error WebView window title: "${pageTitle}"`).toBe(false);
      if (expectedTitle) {
        expect(
          pageTitle,
          `Expected WebView title to contain "${expectedTitle}", got "${pageTitle}"`,
        ).toContain(expectedTitle);
      }

      // 3. Enforce visible body and mounted DOM root with non-zero geometry.
      await expect(activePage.locator('body')).toBeVisible();
      const bodyText = (await activePage.locator('body').innerText()).trim();
      expect(
        /ERR_CONNECTION_REFUSED|ERR_NAME_NOT_RESOLVED|This site can[’']t be reached/i.test(bodyText),
        `Detected browser error page content in body: "${bodyText.slice(0, 120)}"`,
      ).toBe(false);

      const rootNode = activePage.locator(rootSelector).first();
      await expect(rootNode, `Expected visible DOM root matching "${rootSelector}"`).toBeVisible();
      const rootBox = await rootNode.boundingBox();
      expect(rootBox, `Expected non-null bounding box for DOM root "${rootSelector}"`).not.toBeNull();
      expect(rootBox!.width).toBeGreaterThan(0);
      expect(rootBox!.height).toBeGreaterThan(0);

      const hasMountedContent = await rootNode.evaluate(
        (el) => el.childElementCount > 0 || (el.textContent || '').trim().length > 0,
      );
      expect(
        hasMountedContent,
        `Expected DOM root "${rootSelector}" to contain mounted children or text`,
      ).toBe(true);

      // 4. Enforce application version identifier (and exact expectedVersion when configured).
      resolvedVersion = await activePage.evaluate((selector) => {
        const el = document.querySelector(selector);
        if (el) {
          const attr = el.getAttribute('data-app-version') || el.getAttribute('content');
          if (attr && attr.trim()) return attr.trim();
          const text = (el.textContent || '').trim();
          if (text) return text;
        }
        const docAttr = document.documentElement?.getAttribute('data-app-version');
        if (docAttr && docAttr.trim()) return docAttr.trim();
        const winVer = (window as unknown as { __APP_VERSION__?: unknown }).__APP_VERSION__;
        return typeof winVer === 'string' && winVer.trim() ? winVer.trim() : '';
      }, versionSelector);

      expect(
        resolvedVersion.length,
        `Expected non-empty app version via "${versionSelector}", html[data-app-version], or window.__APP_VERSION__`,
      ).toBeGreaterThan(0);
      if (expectedVersion) {
        expect(
          resolvedVersion,
          `Expected app version "${expectedVersion}", got "${resolvedVersion}"`,
        ).toBe(expectedVersion);
      }

      expect(errors).toEqual([]);
    } finally {
      if (targetPage && !targetPage.isClosed()) {
        try {
          const screenshotPath = testInfo.outputPath('webview-cdp.png');
          await targetPage.screenshot({ path: screenshotPath, fullPage: true });
          await testInfo.attach('webview-cdp-screenshot', {
            path: screenshotPath,
            contentType: 'image/png',
          });
        } catch {
          // Best-effort artifact capture when target page is still inspectable.
        }
        if (tracingMode !== 'none') {
          try {
            const tracePath = testInfo.outputPath('webview-cdp-trace.zip');
            if (tracingMode === 'chunk') {
              await targetPage.context().tracing.stopChunk({ path: tracePath });
            } else {
              await targetPage.context().tracing.stop({ path: tracePath });
            }
            await testInfo.attach('webview-cdp-trace', {
              path: tracePath,
              contentType: 'application/zip',
            });
          } catch {
            // Best-effort trace capture.
          }
        }
      }
      if (resolvedUrl) {
        testInfo.annotations.push({ type: 'cdp-url', description: resolvedUrl });
      }
      if (resolvedVersion) {
        testInfo.annotations.push({ type: 'app-version', description: resolvedVersion });
      }
      if (taskId) {
        testInfo.annotations.push({ type: 'task-id', description: taskId });
      }
      testInfo.annotations.push({
        type: 'eval-evidence',
        description: taskId
          ? `.cache/harness/runs/${taskId}/${webviewProfile.evidenceFile || 'eval.json'}`
          : webviewProfile.evidenceFile || 'eval.json',
      });
      await browser.close();
    }
    return;
  }

  attachRuntimeErrorListeners(page, errors);

  await page.goto('/');
  await expect(page.locator('body')).toBeVisible();
  const bodyBox = await page.locator('body').boundingBox();
  expect(bodyBox).not.toBeNull();
  expect(bodyBox!.width).toBeGreaterThan(0);
  expect(bodyBox!.height).toBeGreaterThan(0);
  expect(errors).toEqual([]);
});
