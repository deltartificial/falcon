// Serves the repository root and runs browser/index.html in headless Chromium through
// playwright-core, which this package does not depend on: install it first (CI:
// npm install --no-save playwright-core). CHROME: the browser binary (default: Playwright's
// "chrome" channel, an installed Google Chrome). FALCON_BROWSER_PORT: the port (default: any).
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../..', import.meta.url));
const types = { '.html': 'text/html', '.js': 'text/javascript', '.wasm': 'application/wasm', '.txt': 'text/plain' };
const server = createServer(async (request, response) => {
  const path = normalize(decodeURIComponent(new URL(request.url, 'http://localhost').pathname));
  try {
    const file = join(root, path.endsWith('/') ? `${path}index.html` : path);
    if (!file.startsWith(root)) throw new Error('outside the repository');
    const body = await readFile(file);
    response.writeHead(200, { 'content-type': types[extname(file)] ?? 'application/octet-stream' });
    response.end(body);
  } catch {
    response.writeHead(404);
    response.end();
  }
});
await new Promise((resolve) => server.listen(Number(process.env.FALCON_BROWSER_PORT ?? 0), '127.0.0.1', resolve));
const url = `http://127.0.0.1:${server.address().port}/bindings/node/browser/`;

const { chromium } = await import('playwright-core');
const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: 'chrome' });
let pass = false;
try {
  const page = await browser.newPage();
  page.on('console', (message) => console.log(`console: ${message.text()}`));
  page.on('pageerror', (error) => console.log(`page error: ${error.message}`));
  await page.goto(url);
  await page.waitForFunction(() => document.body.dataset.result !== undefined, null, { timeout: 120_000 });
  const results = (await page.evaluate(() => window.falconResults)) ?? [];
  for (const { name, pass: ok, micros } of results) {
    console.log(`${ok ? 'pass' : 'FAIL'}  ${name.padEnd(28)} ${micros.toFixed(1).padStart(10)} us`);
  }
  console.log(await page.textContent('#status'));
  pass = (await page.evaluate(() => document.body.dataset.result)) === 'pass';
} finally {
  await browser.close();
  server.close();
}
process.exit(pass ? 0 : 1);
