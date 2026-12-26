import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { redactToken as redactFromOverlay } from '../web/overlay.js';
import { redactToken as redactFromPanel } from '../web/panel-stream.js';
import { MAX_DROP_DEPTH, MAX_DROP_FILES, collectDroppedItems } from '../web/transfer.js';
import { installClipboard } from '../web/transfer-clipboard.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, '../web');

test('web/index.html is strict-CSP compliant (no inline executable scripts or on*= handlers)', () => {
  const html = fs.readFileSync(path.join(WEB_DIR, 'index.html'), 'utf8');
  const scriptMatches = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)];
  assert.equal(scriptMatches.length, 2);
  for (const [, attrs, body] of scriptMatches) {
    assert.match(attrs, /\bsrc\s*=/i, 'every <script> in index.html must load an external src');
    assert.equal(body.trim(), '', 'external <script> tags must have empty body');
  }
  assert.match(scriptMatches[0][1], /\bsrc=["']\/boot\.js["']/i);
  assert.match(scriptMatches[1][1], /\btype=["']module["']/i);
  assert.match(scriptMatches[1][1], /\bsrc=["']\/app\.js["']/i);
  assert.match(html, /<link\b[^>]*rel=["']preload["'][^>]*as=["']script["'][^>]*href=["']\/boot\.js["']/i);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i, 'index.html must not contain inline on*= event attributes');
});

function runBootScript({ href = 'https://host.example/', initialStatusText = null } = {}) {
  const bootSrc = fs.readFileSync(path.join(WEB_DIR, 'boot.js'), 'utf8');
  const parsedUrl = new URL(href);
  const replaced = [];
  const fetchCalls = [];
  let elementRemoved = false;
  const initialEl = initialStatusText === null ? null : {
    textContent: initialStatusText,
    remove() { elementRemoved = true; },
  };
  const win = {};
  const sandbox = {
    window: win,
    location: {
      href: parsedUrl.href,
      search: parsedUrl.search,
      pathname: parsedUrl.pathname,
      hash: parsedUrl.hash,
    },
    URL,
    history: {
      replaceState(_state, _title, nextUrl) {
        replaced.push(nextUrl);
      },
    },
    document: {
      getElementById(id) {
        return id === 'tr-initial-status' ? initialEl : null;
      },
    },
    fetch(url, opts) {
      fetchCalls.push({ url, opts: opts ? structuredClone(opts) : opts });
      return Promise.resolve({ ok: true });
    },
  };
  vm.runInNewContext(bootSrc, sandbox);
  return { win, replaced, fetchCalls, elementRemoved };
}

test('web/boot.js strips ?token=, parses JSON initial status island, and falls back to /api/status', () => {
  const withInitial = runBootScript({
    href: 'http://192.168.1.10:17581/display/1?token=ABCDEF&codec=h264#top',
    initialStatusText: JSON.stringify({ name: 'desk', displays: [] }),
  });
  assert.deepEqual(withInitial.replaced, ['/display/1?codec=h264#top']);
  assert.deepEqual(structuredClone(withInitial.win.__trInitialStatus), { name: 'desk', displays: [] });
  assert.equal(withInitial.elementRemoved, true);
  assert.equal(withInitial.fetchCalls.length, 0);

  const withoutInitial = runBootScript({ href: 'http://127.0.0.1:17581/' });
  assert.equal(withoutInitial.replaced.length, 0);
  assert.equal(withoutInitial.win.__trInitialStatus, undefined);
  assert.equal(withoutInitial.fetchCalls.length, 1);
  assert.equal(withoutInitial.fetchCalls[0].url, '/api/status');
  assert.deepEqual(withoutInitial.fetchCalls[0].opts, { cache: 'no-store' });

  const malformedInitial = runBootScript({
    href: 'http://127.0.0.1:17581/',
    initialStatusText: '{bad-json',
  });
  assert.equal(malformedInitial.elementRemoved, true);
  assert.equal(malformedInitial.win.__trInitialStatus, undefined);
  assert.equal(malformedInitial.fetchCalls.length, 1);
});

test('redactToken redacts tokens, /T/ paths, .ts.net hostnames, and LAN/tailnet IPs without corrupting docs URLs', () => {
  assert.equal(redactFromOverlay, redactFromPanel);
  const sample = [
    'Read https://tailremote.com/SKILL.md',
    'url=https://my-mac.tail1a2b3c.ts.net:7443/T/AB12-cd?token=secret123&codec=h264',
    'direct=http://192.168.1.42:17581/t/xyz987',
    'lan10=10.20.30.40 lan172=172.16.0.5 cgnat=100.101.102.103 ll=169.254.12.34',
    'v6=fd7a:115c:a1e0::1234:5678 ll6=fe80::1%en0',
    'cookie=tr_direct=abc123; X-TailRemote-Local: deadbeef',
    'version=2.3.1 os=10.15.7',
  ].join(' ');
  const out = redactFromOverlay(sample);

  assert.ok(out.includes('https://tailremote.com/SKILL.md'));
  assert.ok(out.includes('version=2.3.1'));
  assert.ok(out.includes('os=10.15.7'));
  assert.ok(out.includes('https://<redacted>.ts.net:7443/T/<redacted>?token=<redacted>&codec=h264'));
  assert.ok(out.includes('direct=http://<redacted-ip>:17581/T/<redacted>'));
  assert.ok(out.includes('lan10=<redacted-ip> lan172=<redacted-ip> cgnat=<redacted-ip> ll=<redacted-ip>'));
  assert.ok(out.includes('v6=<redacted-ip> ll6=<redacted-ip>'));
  assert.ok(out.includes('tr_direct=<redacted>'));
  assert.ok(out.includes('X-TailRemote-Local: <redacted>'));
  for (const leak of ['secret123', 'AB12-cd', 'xyz987', 'my-mac.tail1a2b3c.ts.net', '192.168.1.42', '10.20.30.40', '172.16.0.5', '100.101.102.103', '169.254.12.34', 'fd7a:115c:a1e0::1234:5678', 'fe80::1', 'abc123', 'deadbeef']) {
    assert.ok(!out.includes(leak), `Expected ${leak} to be redacted in: ${out}`);
  }
});

test('web/transfer.js uses POST for /api/drop-target and bounds walkEntry depth and file count', async () => {
  const transferSrc = fs.readFileSync(path.join(WEB_DIR, 'transfer.js'), 'utf8');
  assert.match(transferSrc, /fetch\('\/api\/drop-target\?' \+ params\.toString\(\), \{\s*method: 'POST'/);
  assert.equal(MAX_DROP_DEPTH, 32);
  assert.equal(MAX_DROP_FILES, 2000);

  // Build nested directory chain deeper than MAX_DROP_DEPTH (depth 40)
  function makeDir(name, children) {
    return {
      isFile: false,
      isDirectory: true,
      name,
      createReader() {
        let done = false;
        return {
          readEntries(resolve) {
            if (done) { resolve([]); return; }
            done = true;
            resolve(children);
          },
        };
      },
    };
  }
  function makeFile(name) {
    return {
      isFile: true,
      isDirectory: false,
      name,
      file(resolve) { resolve({ name, size: 1 }); },
    };
  }

  let deep = makeFile('too-deep.txt');
  for (let d = 40; d >= 0; d--) {
    deep = makeDir(`d${d}`, [deep]);
  }
  const deepRes = await collectDroppedItems([deep], []);
  assert.equal(deepRes.items.length, 0, 'files nested beyond MAX_DROP_DEPTH must not be collected');

  // At exact depth 32, file IS collected (d0 at depth 0 -> ... -> d31 at depth 31 -> file at depth 32)
  let okTree = makeFile('ok.txt');
  for (let d = 31; d >= 0; d--) {
    okTree = makeDir(`d${d}`, [okTree]);
  }
  const okRes = await collectDroppedItems([okTree], []);
  assert.equal(okRes.items.length, 1);
  assert.equal(okRes.items[0].name, 'ok.txt');

  // Huge directory with 2500 files must be capped at MAX_DROP_FILES (2000)
  const manyChildren = Array.from({ length: 2500 }, (_, i) => makeFile(`f${i}.txt`));
  const wideRes = await collectDroppedItems([makeDir('wide', manyChildren)], []);
  assert.equal(wideRes.items.length, MAX_DROP_FILES);

  // Fallback file list with 2500 entries must also be capped at MAX_DROP_FILES (2000)
  const fallback = Array.from({ length: 2500 }, (_, i) => ({ name: `fb${i}.txt`, size: 1 }));
  const fbRes = await collectDroppedItems([], fallback);
  assert.equal(fbRes.items.length, MAX_DROP_FILES);
});

test('transfer-clipboard.js clears lastLocalSig on resetSession so identical text syncs in new session', async () => {
  const saved = {
    window: Object.getOwnPropertyDescriptor(globalThis, 'window'),
    document: Object.getOwnPropertyDescriptor(globalThis, 'document'),
    navigator: Object.getOwnPropertyDescriptor(globalThis, 'navigator'),
    fetch: Object.getOwnPropertyDescriptor(globalThis, 'fetch'),
  };
  let currentSession = { id: 'sess-1' };
  const posted = [];
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    value: { addEventListener() {} },
  });
  Object.defineProperty(globalThis, 'document', {
    configurable: true,
    value: { hidden: false, addEventListener() {}, hasFocus: () => true },
  });
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: { clipboard: { readText: async () => 'secret-clip' } },
  });
  Object.defineProperty(globalThis, 'fetch', {
    configurable: true,
    value: async (url, opts) => {
      posted.push({ url, method: opts?.method, body: opts?.body ? JSON.parse(opts.body) : null });
      return { ok: true, status: 200, text: async () => '{}' };
    },
  });

  try {
    const clip = installClipboard({
      getCurrent: () => currentSession,
      getHostName: () => 'host',
      showTransferToast() {},
      hideTransferToast() {},
      showClipboardSurface() {},
      restoreStageFocus() {},
    });
    await clip.syncClipboardBeforePaste();
    assert.equal(posted.length, 1);
    // Same text within same session is deduplicated via lastLocalSig
    await clip.syncClipboardBeforePaste();
    assert.equal(posted.length, 1);
    // Resetting session clears lastLocalSig so the next session syncs cleanly
    clip.resetSession();
    currentSession = { id: 'sess-2' };
    await clip.syncClipboardBeforePaste();
    assert.equal(posted.length, 2);
  } finally {
    for (const [key, desc] of Object.entries(saved)) {
      if (desc) Object.defineProperty(globalThis, key, desc);
      else delete globalThis[key];
    }
  }
});
