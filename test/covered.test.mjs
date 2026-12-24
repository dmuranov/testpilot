import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { chromium } from 'playwright';
import { uncover, coveredInPage, openFresh, stillThere } from '../lib/sweep-look.js';
import { todayLine } from '../lib/tester-guide.js';
import { stepCheckPrompt, goalCheckPrompt } from '../lib/ai-judge.js';
import { wordsInPage, quoteIsReal, quoteMisses, oneTry, STYLES, tryPrompt } from '../lib/recheck.js';

const KANBAN = `<h1>Our board with a few tasks</h1><button id=add onclick="s.style.display='block'">Add task</button><button id=card onclick="o.textContent='card opened'">Card one</button><p id=o></p>
  <label id=l style="position:relative;display:inline-block">Tick<input type=checkbox id=c style="position:absolute;left:0;top:0;opacity:0"></label>
  <div id=s style="display:none;position:fixed;inset:0;background:#0008;z-index:10"></div>`;
const HOTEL = `<h1>Plan with special offers</h1><p>$70.00 per guest</p><input id=g value=2 size=2><span>persons</span> <select><option>None</option><option>By email</option></select><input type=password value=secret>
  <p style="display:none">hidden words</p><p>Total $160.00</p><button>Confirm Reservation</button>`;
let browser, server, base;
before(async () => {
  server = http.createServer((q, s) => { s.setHeader('content-type', 'text/html'); s.end(q.url === '/hotel' ? HOTEL : KANBAN); }).listen(0);
  await new Promise((r) => server.once('listening', r));
  base = 'http://127.0.0.1:' + server.address().port; browser = await chromium.launch();
});
after(async () => { await browser?.close(); server?.close(); });

test('a sheet left open by an earlier click is cleared before the next control', async () => {
  for (const url of [base + '/', base + '/#board']) {
    const p = await browser.newPage(); await openFresh(p, url);
    assert.equal(await uncover(p, url, { selector: '#card' }), '', 'nothing on top, nothing reloaded');
    await p.click('#add'); await p.keyboard.press('Escape');
    assert.equal(await p.locator('#card').evaluate(coveredInPage), true);
    assert.equal(await uncover(p, url, { selector: '#card' }), 'reloaded');
    await p.click('#card', { timeout: 2000 });
    assert.equal(await p.textContent('#o'), 'card opened');
    assert.equal(await p.locator('#c').evaluate(coveredInPage), false, 'a box drawn by its label is not covered');
    await p.close();
  }
});

test('words are read together with what stands in the boxes; never a password', async () => {
  const p = await browser.newPage(); await p.goto(base + '/hotel');
  const t = await p.evaluate(wordsInPage);
  assert.ok(quoteIsReal('$160.00 | 2 persons | None', t), t);
  assert.ok(!/secret|hidden words|By email/.test(t));
  assert.deepEqual(quoteMisses('Total | $160.00 | Occupancy', t), ['occupancy']);
  await p.close();
});

const hotel = (answers, asked = [], extra = {}) => oneTry({ browser, startUrl: base + '/hotel', scenario: 'x', claim: '', style: STYLES[0], ...extra,
  ask: async (_s, c) => { asked.push(c.at(-1).text); return answers.shift() || '{"do":"wait"}'; } });
const fin = (verdict, quote) => JSON.stringify({ do: 'finish', verdict, quote, why: 'w' });

test('a quote in its own words is handed back, and still needs real words', async () => {
  const asked = [];
  assert.equal((await hotel([fin('WORKS', 'Occupancy | $160.00'), fin('WORKS', '2 persons | $160.00')], asked)).verdict, 'WORKS');
  assert.match(asked[1], /not accepted yet: "occupancy"/);
  const bad = await hotel([fin('BROKEN', '$90.00'), fin('BROKEN', '$91.00'), fin('BROKEN', '$92.00')]);
  assert.equal(bad.verdict, 'UNSURE'); assert.equal(bad.note, 'the proof was not on the page');
});

test('stopped twice at the booking button, the tester is asked for its verdict', async () => {
  const asked = [], press = '{"do":"click","n":4}';
  const refuse = async (n) => (/Confirm/.test(n) ? 'This is the payment step.' : '');
  const r = await hotel([press, press, fin('WORKS', 'Total $160.00')], asked, { refuse, stopBeforePay: true });
  assert.match(asked[2], /Your next answer must be "finish"/, asked[1]);
  assert.equal(r.verdict, 'WORKS');
  assert.equal((await hotel([press, press, press, press, press], [], { refuse })).verdict, 'UNSURE');
  assert.match(tryPrompt({ scenario: 'x', claim: '', style: STYLES[0], stopBeforePay: true }), /confirmation itself was not opened/);
});

test('a window that closes by a click beside it is closed, and the page is not loaded again', async () => {
  const p = await browser.newPage(); await openFresh(p, base + '/');
  await p.evaluate(() => { document.title = 'not reloaded'; s.innerHTML = '<div style="position:absolute;left:30%;top:20%;width:40%;height:60%;background:#fff">Add task <button>Save</button></div>'; s.onclick = (e) => { if (e.target === s) s.style.display = 'none'; }; });
  await p.click('#add');
  assert.equal(await uncover(p, base + '/', { selector: '#card' }), 'closed');
  assert.equal(await p.title(), 'not reloaded');
  // Something clickable under every spot: no click beside the window, a new page load instead.
  await p.click('#add');
  await p.evaluate(() => { const u = document.createElement('button'); u.style.cssText = 'position:fixed;inset:0;z-index:5'; u.id = 'under'; document.body.append(u); });
  assert.equal(await uncover(p, base + '/', { selector: '#card' }), 'reloaded');
  // Hidden by an earlier click: also a new page load.
  await p.evaluate(() => { card.style.display = 'none'; });
  assert.equal(await uncover(p, base + '/', { selector: '#card' }), 'reloaded');
  assert.equal(await p.locator('#card').isVisible(), true);
  await p.close();
});

test('an app that shows other content on every load: what stands there now, by its own name', async () => {
  const p = await browser.newPage();
  await p.setContent('<ul><li><button id=a>Fix the roof</button></li></ul><button id=m>Menu</button><button id=t>Call Ana about the invoice</button>');
  const at = (selector, label) => stillThere(p, { selector, label, named: true, kind: 'button' });
  assert.equal(await at('#a', 'Fix the roof'), 'same');
  assert.equal(await at('#a', 'Menu'), 'elsewhere');
  assert.deepEqual(await at('#a', 'Paint the wall'), { now: 'Fix the roof' });
  assert.equal(await at('#zz', 'Paint the wall'), 'gone');
  await p.close();
});

test('every tester and judge knows what day it is, also over the new year', () => {
  assert.match(todayLine(new Date('2026-12-23T17:00:00Z')), /TODAY IS Wednesday,? 23 December 2026\. "Next month" is January 2027/);
  assert.match(todayLine(new Date('2027-01-31T23:00:00Z')), /"Next month" is February 2027/);
  for (const p of [tryPrompt({ scenario: 'x', claim: '', style: STYLES[0] }), stepCheckPrompt({ scenario: 'x' }), goalCheckPrompt({ scenario: 'x', steps: [] })]) assert.ok(p.includes(todayLine()));
});

test('a click into a box says how to write in it, and the same click twice is pointed out', async () => {
  const asked = [], c = '{"do":"click","n":1}';
  const r = await hotel([c, c, '{"do":"type","n":1,"text":"3"}', fin('WORKS', '3 persons')], asked);
  assert.match(asked[1], /The cursor is in that box now.*"n":1/);
  assert.doesNotMatch(asked[1], /in a row/);
  assert.match(asked[2], /same thing 2 times in a row and nothing on the page changed/);
  assert.equal(r.verdict, 'WORKS', 'typing replaced the 2');
});
