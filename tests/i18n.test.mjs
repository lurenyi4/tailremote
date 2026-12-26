import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { I18N_VERSION, SUPPORTED_LOCALES, setLocale, t } from '../web/i18n.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const I18N_PACKS_DIR = path.resolve(__dirname, '../web/i18n');
const I18N_JS_PATH = path.resolve(__dirname, '../web/i18n.js');

test('all 8 bundled locale JSON packs exist and contain valid non-empty string entries', () => {
  const externalLocales = SUPPORTED_LOCALES.filter((lang) => lang !== 'en');
  assert.equal(externalLocales.length, 8);

  const files = fs.readdirSync(I18N_PACKS_DIR).filter((f) => f.endsWith('.json')).sort();
  assert.deepEqual(
    files,
    externalLocales.map((lang) => `${lang}.json`).sort(),
  );

  for (const lang of externalLocales) {
    const packPath = path.join(I18N_PACKS_DIR, `${lang}.json`);
    const pack = JSON.parse(fs.readFileSync(packPath, 'utf8'));
    assert.ok(pack && typeof pack === 'object' && !Array.isArray(pack), `${lang}.json must be a JSON object`);

    const entries = Object.entries(pack);
    assert.ok(entries.length > 0, `${lang}.json must not be empty`);
    for (const [key, value] of entries) {
      assert.equal(typeof value, 'string', `${lang}.json key ${key} must map to a string`);
      assert.ok(value.trim().length > 0, `${lang}.json key ${key} must be non-empty`);
    }
    assert.ok(typeof pack['conn.connect'] === 'string' && pack['conn.connect'] !== 'conn.connect');
    assert.ok(typeof pack['stage.aria'] === 'string' && pack['stage.aria'] !== 'stage.aria');
  }
});

test('web/i18n.js removes external CDN URL and fetches same-origin /i18n packs with safe options', async () => {
  const src = fs.readFileSync(I18N_JS_PATH, 'utf8');
  assert.doesNotMatch(src, /dl\.tailremote\.com/i);
  assert.match(src, /DEFAULT_I18N_BASE\s*=\s*['"]\/i18n['"]/);

  const calls = [];
  const origFetch = globalThis.fetch;
  const origBase = globalThis.__TAILREMOTE_I18N_BASE__;
  globalThis.__TAILREMOTE_I18N_BASE__ = 'https://evil.example/i18n';
  globalThis.fetch = async (url, opts) => {
    calls.push({ url, opts });
    return {
      ok: true,
      async json() {
        return { 'conn.connect': '接続' };
      },
    };
  };
  try {
    const ok = await setLocale('ja');
    assert.equal(ok, true);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, `/i18n/ja.json?v=${I18N_VERSION}`);
    assert.equal(calls[0].opts?.credentials, 'same-origin');
    assert.equal(calls[0].opts?.referrerPolicy, 'no-referrer');
    assert.equal(t('conn.connect'), '接続');
  } finally {
    await setLocale('en');
    globalThis.fetch = origFetch;
    if (origBase === undefined) delete globalThis.__TAILREMOTE_I18N_BASE__;
    else globalThis.__TAILREMOTE_I18N_BASE__ = origBase;
  }
});
