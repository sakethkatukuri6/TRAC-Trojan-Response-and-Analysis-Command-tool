// Real browser regression tests. The Python helper creates an isolated test
// database and encrypted vault, parses a generated benign PE, and never executes it.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const path = require('node:path');
const { test, before, after } = require('node:test');
const { chromium } = require('playwright-core');
const { createHash } = require('node:crypto');

const root = path.resolve(__dirname, '../../..');
let browser;
let server;
let url;

before(async () => {
  const python = process.env.TRAC_TEST_PYTHON || path.join(
    root, '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python',
  );
  server = spawn(python, [path.join(__dirname, 'serve_console.py')], { cwd: root, windowsHide: true });
  let diagnostics = '';
  server.stderr.on('data', chunk => { diagnostics = (diagnostics + chunk).slice(-3000); });
  url = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`QA server did not start: ${diagnostics}`)), 15000);
    let output = '';
    server.stdout.on('data', chunk => {
      output += chunk;
      if (output.includes('\n')) {
        clearTimeout(timer);
        try { resolve(JSON.parse(output.split('\n')[0]).url); } catch (error) { reject(error); }
      }
    });
    server.once('error', error => { clearTimeout(timer); reject(error); });
    server.once('exit', code => {
      clearTimeout(timer);
      reject(new Error(`QA server exited (${code}): ${diagnostics}`));
    });
  });
  const options = { headless: true };
  if (process.env.TRAC_TEST_BROWSER_EXECUTABLE) {
    options.executablePath = process.env.TRAC_TEST_BROWSER_EXECUTABLE;
  } else {
    options.channel = process.env.TRAC_TEST_BROWSER_CHANNEL || (process.platform === 'win32' ? 'msedge' : 'chrome');
  }
  browser = await chromium.launch(options);
});

after(async () => {
  try {
    if (browser) await browser.close();
  } finally {
    if (server && server.exitCode === null && server.pid) {
      const exited = once(server, 'exit');
      server.stdin.end('stop\n');
      const timer = setTimeout(() => server.kill(), 10000);
      await exited;
      clearTimeout(timer);
    }
  }
});

async function newPage(t, signedIn = false) {
  const context = await browser.newContext();
  t.after(() => context.close());
  if (signedIn) {
    const response = await context.request.post(`${url}/api/auth/login`, {
      data: { username: 'admin', password: 'temporary-console-browser-password' },
    });
    assert.equal(response.status(), 200);
  }
  const page = await context.newPage();
  page.setDefaultTimeout(6000);
  return { context, page };
}

async function loadedAnalysis(page) {
  await page.getByRole('link', { name: '[EXPORT PDF REPORT]', exact: true }).waitFor();
}

test('signed-out dashboard makes no private analysis requests', { timeout: 20000 }, async (t) => {
  const { page } = await newPage(t);
  const privateRequests = [];
  page.on('request', request => {
    if (new URL(request.url()).pathname.startsWith('/api/analyses')) privateRequests.push(request.url());
  });
  const sessionChecked = page.waitForResponse(response => new URL(response.url()).pathname === '/api/auth/me');
  await page.goto(url);
  await sessionChecked;
  await page.waitForLoadState('networkidle');
  assert.deepEqual(privateRequests, []);
  assert.equal(await page.getByRole('link', { name: '[EXPORT PDF REPORT]', exact: true }).count(), 0);
});

test('signing in through the real form loads existing analyses without reloading', { timeout: 20000 }, async (t) => {
  const { page } = await newPage(t);
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.goto(url);
  await page.getByRole('button', { name: '[LOGIN]', exact: true }).click();
  await page.locator('form input:not([type=password])').fill('admin');
  await page.locator('form input[type=password]').fill('temporary-console-browser-password');
  await page.getByRole('button', { name: 'SIGN IN', exact: true }).click();
  await loadedAnalysis(page);
  assert.equal(await page.getByRole('button', { name: '[LOGOUT]', exact: true }).count(), 1);
  assert.deepEqual(errors, []);
});

test('logout clears loaded results and report links', { timeout: 20000 }, async (t) => {
  const { page } = await newPage(t, true);
  await page.goto(url);
  await loadedAnalysis(page);
  await page.getByRole('button', { name: '[LOGOUT]', exact: true }).click();
  await page.getByRole('button', { name: '[LOGIN]', exact: true }).waitFor();
  assert.equal(await page.getByRole('link', { name: '[EXPORT PDF REPORT]', exact: true }).count(), 0);
  assert.equal(await page.getByRole('button', { name: /session_qa\.exe/ }).count(), 0);
});

test('an expired cookie clears data and offers sign-in on the next private request', { timeout: 20000 }, async (t) => {
  const { page, context } = await newPage(t, true);
  await page.goto(url);
  await loadedAnalysis(page);
  await context.clearCookies();
  await page.getByRole('button', { name: /session_qa\.exe/ }).click();
  await page.getByRole('heading', { name: 'Console Sign-In' }).waitFor();
  assert.equal(await page.getByRole('link', { name: '[EXPORT PDF REPORT]', exact: true }).count(), 0);
});

test('a delayed read response cannot restore data after logout', { timeout: 20000 }, async (t) => {
  const { page } = await newPage(t, true);
  await page.goto(url);
  await loadedAnalysis(page);
  let release;
  let received;
  const responseHeld = new Promise(resolve => { received = resolve; });
  const responseReleased = new Promise(resolve => { release = resolve; });
  t.after(() => release());
  await page.route('**/api/analyses/*/view', async route => {
    const response = await route.fetch();
    received();
    await responseReleased;
    await route.fulfill({ response }).catch(() => {});
  });
  await page.getByRole('button', { name: /session_qa\.exe/ }).click();
  await responseHeld;
  await page.getByRole('button', { name: '[LOGOUT]', exact: true }).click();
  await page.getByRole('button', { name: '[LOGIN]', exact: true }).waitFor();
  release();
  await page.waitForLoadState('networkidle');
  assert.equal(await page.getByRole('link', { name: '[EXPORT PDF REPORT]', exact: true }).count(), 0);
});

test('browser upload over 1 MiB reaches the real pipeline with spooling forbidden', { timeout: 20000 }, async (t) => {
  const { page } = await newPage(t, true);
  await page.goto(url);
  await loadedAnalysis(page);
  await page.getByRole('button', { name: '+ Upload Sample', exact: true }).click();
  const payload = Buffer.from('TRAC-BROWSER-UPLOAD-MEMORY-ONLY!\n'.repeat(40000));
  await page.locator('input[type=file]').setInputFiles({
    name: 'large-benign.bin', mimeType: 'application/octet-stream', buffer: payload,
  });
  const uploaded = page.waitForResponse(response => new URL(response.url()).pathname === '/api/samples/upload');
  await page.getByRole('button', { name: 'Ingest & Analyze', exact: true }).click();
  const response = await uploaded;
  assert.equal(response.status(), 200);
  const { document } = await response.json();
  assert.equal(document.sample.size_bytes, payload.length);
  assert.equal(document.sample.sha256, createHash('sha256').update(payload).digest('hex'));
  assert.equal(document.sample.stored_encrypted, true);
  assert.equal(document.dynamic.status, 'skipped');
  await page.getByRole('link', { name: '[EXPORT PDF REPORT]', exact: true }).waitFor();
});
