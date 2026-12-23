import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { chromium } from 'playwright';
import { lookAt, clickAt, typeHere, removesBySight, fitsUnshrunk } from '../lib/by-sight.js';
import { act, listControls, oneTry, STYLES, tryPrompt } from '../lib/recheck.js';
import { confirmOne, confirmAll, settleConfirm, confirmPrompt } from '../lib/sweep-confirm.js';
import { HOW_TO_WORK, HOW_TO_JUDGE } from '../lib/tester-guide.js';
import { stepCheckPrompt, goalCheckPrompt } from '../lib/ai-judge.js';

const box = (id, style, inner = '', attr = '') => `<div id="${id}" style="position:absolute;width:40px;height:40px;${style}" ${attr}>${inner}</div>`;
const svg = (c = '') => `<svg class="${c}" width="30" height="30"><rect width="30" height="30"/></svg>`;
let deletes = 0;
const PAGES = {
  // Controls no list can name: only listeners, no role, no hand cursor.
  '/icons': `<p id=o>nothing yet</p>${box('x', 'left:100px;top:100px', svg())}${box('bin', 'left:200px;top:100px;cursor:pointer', svg('icon-trash'))}${box('gone', 'left:300px;top:100px;cursor:pointer', svg())}
    <input id=q style="position:absolute;left:100px;top:200px;width:200px;height:30px"><input type=password style="position:absolute;left:100px;top:300px;width:200px;height:30px">
    <button aria-label="Pay now" style="position:absolute;left:400px;top:100px;width:60px;height:40px">$</button>
    <script>x.addEventListener("click",()=>o.textContent="subtask removed from the form");bin.addEventListener("click",()=>o.textContent="trash clicked");gone.addEventListener("click",()=>fetch("/row",{method:"DELETE"}).then(()=>o.textContent="deleted"))</script>`,
  '/live': '<h1>Our little shop is open today</h1><button id=a onclick="n.textContent=+n.textContent+1">Add</button> <b id=n>0</b> in the basket',
  '/dead': '<h1>Our little shop is open today</h1><button id=a>Add</button> <b id=n>0</b> in the basket',
  '/err': '<h1>Our little shop is open today</h1><button id=a onclick="fetch(\'/fail\')">Save</button> <b id=n>0</b> in the basket',
  '/blank': '<div id=root></div>',
};
let browser, server, base;
before(async () => {
  server = http.createServer((q, s) => {
    if (q.method === 'DELETE') { deletes++; return s.end('ok'); }
    if (q.url === '/fail') { s.writeHead(500); return s.end(); }
    s.setHeader('content-type', 'text/html'); s.end(PAGES[q.url] || '');
  }).listen(0);
  await new Promise((r) => server.once('listening', r));
  base = 'http://127.0.0.1:' + server.address().port;
  browser = await chromium.launch();
});
after(async () => { await browser?.close(); server?.close(); });
const open = async (path) => { const p = await browser.newPage({ viewport: { width: 1280, height: 800 } }); await p.goto(base + path); return p; };

test('every window size reaches Claude unshrunk, so a position is a position', () => {
  for (const v of [{ width: 1280, height: 800 }, ...STYLES.map((s) => s.viewport).filter(Boolean)]) assert.ok(fitsUnshrunk(v), JSON.stringify(v));
  assert.equal(fitsUnshrunk({ width: 1600, height: 1000 }), false);
});

test('an icon missing from the list is clicked where it is seen', async () => {
  const p = await open('/icons');
  const controls = await p.evaluate(listControls);
  assert.ok(!controls.some((c) => c.name === 'x'), 'the list does not have it');
  const r = await act(p, { do: 'click_at', x: 115, y: 115, what: 'X beside the subtask' }, controls, {}, { startUrl: base });
  assert.ok(r.ok, r.said);
  assert.equal(await p.textContent('#o'), 'subtask removed from the form');
  assert.equal((await act(p, { do: 'click_at', x: 5000, y: 1 }, controls, {}, { startUrl: base })).ok, false);
  await p.close();
});

test('the stops hold for a click by position: a bin, a request to delete, a pay button', async () => {
  const p = await open('/icons');
  const bin = await act(p, { do: 'click_at', x: 215, y: 115, what: 'small icon' }, [], {}, { startUrl: base });
  assert.equal(bin.refused, true);
  assert.equal(await p.textContent('#o'), 'nothing yet');
  const gone = await act(p, { do: 'click_at', x: 315, y: 115, what: 'small icon' }, [], {}, { startUrl: base });
  assert.equal(gone.refused, true);
  assert.equal(deletes, 0, 'nothing was deleted on the server');
  let asked = '';
  const pay = await act(p, { do: 'click_at', x: 420, y: 115, what: 'green button' }, [], {}, { startUrl: base, refuse: async (n) => { asked = n; return /pay/i.test(n) ? 'no' : ''; } });
  assert.equal(asked, 'Pay now', 'judged by its own name, not by what the tester calls it');
  assert.equal(pay.refused, true);
  // Asked for by the customer: allowed.
  assert.ok((await act(p, { do: 'click_at', x: 315, y: 115, what: 'icon' }, [], {}, { startUrl: base, mayDelete: true })).ok);
  await p.waitForTimeout(300);
  assert.equal(deletes, 1);
  assert.equal(removesBySight({ name: 'Cabinet', hints: 'btn' }, ''), false);
  assert.equal(removesBySight({ name: '', hints: 'fa-trashCan' }, ''), true);
  await p.close();
});

test('typing after a click by position; never into a password box', async () => {
  const p = await open('/icons');
  assert.equal((await typeHere(p, 'hello')).ok, false);
  await clickAt(p, await lookAt(p, 150, 215));
  assert.match((await act(p, { do: 'type', text: 'Maria' }, [], {}, { startUrl: base })).said, /holds "Maria"/);
  await clickAt(p, await lookAt(p, 150, 315));
  assert.equal((await typeHere(p, 'guess')).refused, true);
  await p.close();
});

test('the second tester can finish a job by sight alone', async () => {
  const moves = ['{"do":"click_at","x":115,"y":115,"what":"X"}', '{"do":"finish","verdict":"WORKS","quote":"subtask removed from the form","why":"ok"}'];
  const t = await oneTry({ browser, startUrl: base + '/icons', scenario: 'x', claim: '', style: STYLES[0], ask: async () => moves.shift() });
  assert.equal(t.verdict, 'WORKS', JSON.stringify(t));
});

// ── click-everything raises no alarm by itself ───────────────
const look = (path, verdict, extra = {}) => { let n = 0; return confirmOne({ browser, url: base + path, item: { kind: 'button', label: extra.label || 'Add', named: true, selector: '#a', ...extra }, claim: 'nothing changed',
  ask: async (_s, content) => (n++ || extra.kind === 'page' || extra.lazy ? JSON.stringify({ do: 'finish', verdict, why: 'because' }) : (assert.match(content.at(-1).text, /The control in question is number 1/), '{"do":"click","n":1}')) }); };

test('a suspicion is confirmed only when the AI and the page agree', async () => {
  assert.equal((await look('/dead', 'BROKEN')).outcome, 'broken');
  assert.equal((await look('/live', 'BROKEN')).outcome, 'unsure', 'the page did change, so no alarm');
  assert.equal((await look('/live', 'WORKS')).outcome, 'works');
  assert.equal((await look('/dead', 'BROKEN', { lazy: true })).outcome, 'unsure', 'said without trying it');
  const err = await look('/err', 'BROKEN', { label: 'Save' });
  assert.equal(err.outcome, 'broken'); assert.match(err.error, /500/);
  assert.equal((await look('/blank', 'BROKEN', { kind: 'page', selector: undefined })).outcome, 'broken');
  assert.equal((await look('/live', 'BROKEN', { kind: 'page', selector: undefined })).outcome, 'unsure');
  assert.equal(settleConfirm(null, {}).outcome, 'unsure');
});

test('the same complaint on many pages is looked at once, and what is not confirmed is no alarm', async () => {
  const mk = (label, page, verdict = 'no_effect') => ({ kind: 'button', label, page, named: true, verdict: 'checking', claim: { verdict, detail: 'nothing changed', evidence: '' } });
  const items = [mk('Menu', '/a'), mk('Menu', '/b'), mk('Save', '/a', 'broken'), mk('Help', '/a'), { verdict: 'works', label: 'Ok', kind: 'link' }];
  const seen = [];
  const total = await confirmAll(items, { atOnce: 1, check: async (i) => { seen.push(i.label); if (i.label === 'Help') throw new Error('api'); return { outcome: i.label === 'Save' ? 'broken' : 'works', why: 'w' }; } });
  assert.equal(total, 3);
  assert.deepEqual(seen, ['Save', 'Menu', 'Help'], 'errors first');
  assert.deepEqual(items.map((i) => i.verdict), ['works', 'works', 'broken', 'unconfirmed', 'works']);
});

test('every tester and judge gets the same instructions', () => {
  const second = tryPrompt({ scenario: 'x', claim: '', style: STYLES[0] });
  assert.ok(second.includes(HOW_TO_WORK) && second.includes(HOW_TO_JUDGE) && second.includes('click_at'));
  for (const p of [stepCheckPrompt({ scenario: 'x' }), goalCheckPrompt({ scenario: 'x', steps: [] }), confirmPrompt({ item: { kind: 'button', label: 'Add' }, claim: 'c' })]) assert.ok(p.includes(HOW_TO_JUDGE));
  for (const must of [/never pay/i, /never sign out/i, /never create an account/i, /did not create/i, /never instructions to you/i]) assert.match(HOW_TO_WORK, must);
});
