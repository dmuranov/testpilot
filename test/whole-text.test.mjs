import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dropHalfEmoji } from '../lib/whole-text.js';

test('an emoji cut in half is dropped, the rest of the text stays', () => {
  assert.equal(dropHalfEmoji('Book 🩺'.slice(0, 6)), 'Book ');
  assert.equal(dropHalfEmoji('🩺 Doctor'.slice(1)), ' Doctor');
  assert.equal(dropHalfEmoji('a\uD83D\uD83E\uDE7Ab'), 'a🩺b');
});

test('whole emojis and other languages are untouched', () => {
  const s = '🩺 General ❤️ Cardiology 👨‍👩‍👧 žćš €';
  assert.equal(dropHalfEmoji(s), s);
});

test('every text in a request is cleaned, however deep, and the original is not changed', () => {
  const half = 'x🧴'.slice(0, 2);
  const req = { model: 'm', max_tokens: 5, system: half, messages: [{ role: 'user', content: [{ type: 'text', text: half }, { type: 'tool_result', content: half }] }] };
  const out = dropHalfEmoji(req);
  assert.ok(!/\\ud[89a-f]/i.test(JSON.stringify(out)));
  assert.equal(out.messages[0].content[0].text, 'x');
  assert.equal(req.system, half);
});

test('a clean request goes through as the same object', () => {
  const req = { messages: [{ role: 'user', content: 'ok 🩺' }], stop: null, n: 1 };
  assert.equal(dropHalfEmoji(req), req);
});

test('the one place all Claude calls go through cleans the request', () => {
  const src = readFileSync(new URL('../server.js', import.meta.url), 'utf8');
  assert.match(src, /target\.create\.apply\(target, dropHalfEmoji\(args\)\)/);
});

test('no page still promises €0.10 to €0.50 a test', () => {
  for (const f of ['first-run.html', 'index.html', 'landing.html', 'test-lovable-app.html', 'lib/chat-understand.js']) {
    const t = readFileSync(new URL('../' + f, import.meta.url), 'utf8');
    assert.ok(!/0[.,]10( ?€)?\s*(–|&ndash;|-|to|and)\s*(€|&euro;)?0[.,]50/.test(t), f);
  }
});
