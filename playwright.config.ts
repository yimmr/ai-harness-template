import { defineConfig } from '@playwright/test';

const e2eMode = process.env.E2E_MODE ?? 'app';
const isFixtureMode = e2eMode === 'fixture';
const cdpEndpoint = process.env.CDP_ENDPOINT;
const baseURL = process.env.E2E_BASE_URL ?? 'http://127.0.0.1:4173';
const parsedBaseUrl = new URL(baseURL);
const serverHost = parsedBaseUrl.hostname || '127.0.0.1';
const serverPort = Number(parsedBaseUrl.port || '4173');

const fixtureServerScript = [
  "const http = require('node:http');",
  "const fs = require('node:fs');",
  "const path = require('node:path');",
  "const root = path.resolve('tests/fixtures/web');",
  "const mime = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8' };",
  'http.createServer((req, res) => {',
  `  const url = new URL(req.url || '/', 'http://${serverHost}:${serverPort}');`,
  '  const rel = url.pathname === \'/\' ? \'index.html\' : url.pathname.replace(/^\\/+/, \'\');',
  '  const target = path.resolve(root, rel);',
  '  const withinRoot = path.relative(root, target);',
  "  if (withinRoot.startsWith('..') || path.isAbsolute(withinRoot) || !fs.existsSync(target) || fs.statSync(target).isDirectory()) {",
  "    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });",
  "    res.end('Not found');",
  '    return;',
  '  }',
  "  res.writeHead(200, { 'Content-Type': mime[path.extname(target)] || 'application/octet-stream' });",
  '  fs.createReadStream(target).pipe(res);',
  `}).listen(${serverPort}, '${serverHost}');`,
].join(' ');

export default defineConfig({
  testDir: './tests/e2e',
  testIgnore: isFixtureMode ? undefined : ['**/fixture.spec.ts'],
  timeout: 30_000,
  retries: process.env.CI ? 1 : 0,
  outputDir: '.cache/playwright-artifacts',
  metadata: {
    scope: isFixtureMode ? 'reference-fixture' : cdpEndpoint ? 'webview-cdp' : 'app',
    e2eMode,
  },
  reporter: [['list'], ['html', { open: 'never', outputFolder: '.cache/playwright-report' }]],
  use: {
    baseURL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  webServer: cdpEndpoint || process.env.E2E_SKIP_SERVER
    ? undefined
    : isFixtureMode
      ? {
          command: `node -e "${fixtureServerScript}"`,
          url: baseURL,
          reuseExistingServer: false,
          timeout: 30_000,
        }
      : {
          command: 'pnpm dev --port 4173',
          url: baseURL,
          reuseExistingServer: true,
          timeout: 60_000,
        },
});
