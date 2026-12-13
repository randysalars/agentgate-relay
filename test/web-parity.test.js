import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createRelayApp } from '../src/worker.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const WEB_DIR = path.join(REPO_ROOT, 'web');

test('web/ static assets enforce strict CSP, zero external dependencies, and safe DOM patterns', () => {
  const headersPath = path.join(WEB_DIR, '_headers');
  const htmlPath = path.join(WEB_DIR, 'index.html');
  const notFoundPath = path.join(WEB_DIR, '404.html');
  const jsPath = path.join(WEB_DIR, 'app.js');
  const cssPath = path.join(WEB_DIR, 'styles.css');

  for (const filePath of [headersPath, htmlPath, notFoundPath, jsPath, cssPath]) {
    assert.ok(fs.existsSync(filePath), `Expected ${path.relative(REPO_ROOT, filePath)} to exist`);
  }

  const headers = fs.readFileSync(headersPath, 'utf8');
  assert.match(headers, /Content-Security-Policy:.*connect-src 'none'/);
  assert.match(headers, /Content-Security-Policy:.*script-src 'self'/);
  assert.match(headers, /Content-Security-Policy:.*style-src 'self'/);
  assert.match(headers, /X-Content-Type-Options:\s*nosniff/);
  assert.match(headers, /X-Frame-Options:\s*DENY/);
  assert.match(headers, /Referrer-Policy:\s*no-referrer/);

  const html = fs.readFileSync(htmlPath, 'utf8');
  assert.doesNotMatch(html, /fonts\.googleapis\.com|cdn\.jsdelivr\.net|unpkg\.com/i);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i, 'No inline HTML event handlers');
  assert.match(html, /id="tier-enterprise"/);
  assert.match(html, /id="cta-enterprise"[^>]*href="https:\/\/buy\.stripe\.com\/8x23cw7Yg5ud4GM2Lx2Fa0k"/);
  assert.match(html, /\$999\b/);
  assert.match(html, /1,000,000/);
  assert.match(html, /GET \/v1\/compliance\/report/);

  const js = fs.readFileSync(jsPath, 'utf8');
  assert.doesNotMatch(js, /\.innerHTML\s*=/, 'Never assign innerHTML in web/app.js');
  assert.doesNotMatch(js, /\bdocument\.write\s*\(/, 'Never call document.write in web/app.js');
  assert.doesNotMatch(js, /\bfetch\s*\(/, 'Client simulator must never perform network fetch');
  assert.match(js, /enterprise:\s*'https:\/\/buy\.stripe\.com\/8x23cw7Yg5ud4GM2Lx2Fa0k'/);

  execFileSync(process.execPath, ['--check', jsPath], { stdio: 'pipe' });
});

test('worker returns 400 on malformed percent-encoding in approval ticket path', async () => {
  const app = createRelayApp();
  const env = { RELAY_API_TOKEN: 'relay-test-secret-alpha' };
  const res = await app.fetch(
    new Request('https://relay.example.test/v1/approvals/%E0%A4%A', {
      method: 'GET',
      headers: { Authorization: 'Bearer relay-test-secret-alpha' },
    }),
    env,
  );
  assert.equal(res.status, 400);
  const body = await res.json();
  assert.equal(body.error, 'Invalid ticket identifier');
});
