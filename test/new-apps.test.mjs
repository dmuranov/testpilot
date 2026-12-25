// The faults of the 20 new apps, 24 December 2026 (docs/2026-12-24-20-new-apps.md).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import { chromium } from 'playwright';
import { decide, investigate, oneTry, settleRun, sameProblem, claimHasProof, quotedWords, STYLES, act, listControls } from '../lib/recheck.js';
import { placeOf, lookAt, clickAt } from '../lib/by-sight.js';
import { assessScenario } from '../lib/scenario-words.js';
import { lookupHost } from '../routes/ssrf.js';

// The number game, build 4: the hints are swapped, the answer happens to be 12.
const GAME = `<h1>The number game</h1><label>Guess <input id=g></label><button onclick="const v=+g.value;o.textContent=v===12?'Correct, it took 2 turns!':v+(v<12?': Too high!':': Too low!')">Submit</button><p id=o></p>`;
const DOUBLE = `<h1>Practice</h1><p id=t style="margin-top:1200px">Text</p><button ondblclick="o.textContent='Your double click worked!'">Double-click me</button><button ondblclick="o.textContent='deleted'">Delete all</button><p id=o></p>`;
let browser, server, base;
before(async () => {
  server = http.createServer((q, s) => { s.setHeader('content-type', 'text/html'); s.end(q.url === '/double' ? DOUBLE : GAME); }).listen(0);
  await new Promise((r) => server.once('listening', r));
  base = 'http://127.0.0.1:' + server.address().port; browser = await chromium.launch();
});
after(async () => { await browser?.close(); server?.close(); });

const CLAIM = 'Agent submitted guess "2" and received feedback "2: Too high!". That is impossible: 2 is the lowest roll.';
const V = (...v) => v.map((verdict) => ({ verdict }));
// Answers in order, and keeps what the tester was told.
const script = (list, told = []) => { let i = 0; return { told, ask: async (sys, content) => { told.push(content.at(-1).text); return JSON.stringify(list[Math.min(i++, list.length - 1)]); } }; };
const PLAY = [{ do: 'type', n: 1, text: '2' }, { do: 'click', n: 2 }, { do: 'type', n: 1, text: '12' }, { do: 'click', n: 2 }];
const tryIt = (s, extra = {}) => oneTry({ browser, startUrl: base + '/', scenario: 'Guess 2, then 12. 2 is not called too high.', claim: CLAIM, style: STYLES[0], ask: s.ask, ...extra });

test('a fault quoted from the page is not dropped by a single "works"', () => {
  assert.equal(decide(V('WORKS')), 'WORKS', 'without proof one is enough, as before');
  assert.equal(decide(V('WORKS'), 5, true), null);
  assert.equal(decide(V('UNSURE', 'UNSURE', 'UNSURE', 'WORKS'), 5, true), null);
  assert.equal(decide(V('UNSURE', 'UNSURE', 'UNSURE', 'WORKS', 'UNSURE'), 5, true), 'UNSURE', 'never "works"');
  assert.equal(decide(V('WORKS', 'WORKS'), 5, true), 'WORKS');
  assert.equal(decide([{ verdict: 'WORKS', contested: true }]), null);
  assert.equal(decide(V('BROKEN', 'BROKEN'), 5, true), 'BUG');
});

test('proof is only what the first tester\'s steps really showed', () => {
  assert.deepEqual(quotedWords(CLAIM), ['2: too high!']);
  assert.ok(claimHasProof(CLAIM, [{ shows: 'Turn: 2 | 2: Too high!' }]));
  assert.ok(!claimHasProof(CLAIM, [{ shows: 'Turn: 2 | 2: Too low!' }, {}]));
  assert.ok(!claimHasProof('The button does nothing', [{ shows: 'anything' }]));
  assert.deepEqual(quotedWords("the customer's cart and the shop's total"), [], 'an apostrophe is not a quotation mark');
});

test('the tester remembers what the page answered, and has to look at the disputed moment', async () => {
  const s = script([...PLAY, { do: 'finish', verdict: 'WORKS', quote: 'Correct, it took 2 turns!', why: 'It never said too high.' }, { do: 'finish', verdict: 'BROKEN', quote: '2: Too high!', why: 'The lowest number is called too high.' }]);
  const r = await tryIt(s);
  assert.equal(r.verdict, 'BROKEN', 'words that were on the page a moment ago count here');
  assert.match(s.told[3], /The page then showed: "2: Too high!"/);
  assert.match(s.told.at(-1), /Before you say it works: after .*2: Too high!/);
});

test('a "works" that is kept after that look counts, but needs a second one', async () => {
  const ok = { do: 'finish', verdict: 'WORKS', quote: 'Correct, it took 2 turns!', why: 'That is how the game counts.' };
  const r = await tryIt(script([...PLAY, ok, ok]));
  assert.equal(r.verdict, 'WORKS'); assert.equal(r.contested, true);
  const clean = await tryIt(script([{ do: 'type', n: 1, text: '12' }, { do: 'click', n: 2 }, ok]), { claim: '' });
  assert.equal(clean.verdict, 'WORKS'); assert.ok(!clean.contested);
});

test('settleRun passes the proof on, and the report says unsure instead of works', async () => {
  const run = async (_c, _t, more) => investigate({ ...more, runTry: async () => ({ verdict: n++ === 3 ? 'WORKS' : 'UNSURE', why: 'x', log: [] }) });
  let n = 0;
  const r = { status: 'completed_with_bugs', summary: {}, steps: [{ shows: '2: Too high!' }], bugs: [{ category: 'app_bug', description: CLAIM }] };
  await settleRun({ result: r, investigate: run });
  assert.equal(r.status, 'incomplete'); assert.ok(r.summary.unsure);
});

test('one fault in two descriptions is checked and listed once; two faults stay two', async () => {
  const A = 'Answer field shows 9 as the result of adding 6 and 3 on Build 2. The page should show "^9$", but it does not.';
  const B = 'Answer field displays 63 instead of the expected 9, confirming Build 2 has a calculation bug where Add concatenates strings instead of summing numbers. The page should show "63", but it does not.';
  assert.ok(sameProblem(B, A, { quote: '63' }));
  assert.ok(!sameProblem('The phone number ends in 891 instead of 890.', 'The last name Lopez is cut to Lope.', { quote: 'Lope' }));
  assert.ok(!sameProblem('The cart total is $630', 'The answer field shows a wrong total', { quote: '63' }), '63 is not 630');
  let looks = 0;
  const go = async (list) => { looks = 0; const r = { status: 'completed_with_bugs', summary: {}, steps: [], bugs: list.map((description) => ({ category: 'app_bug', description })) }; await settleRun({ result: r, investigate: async (c) => { looks++; return { outcome: 'BUG', tries: [{ log: [] }, { log: [] }], best: { why: 'Seen: ' + c, quote: '63', log: [] } }; } }); return r; };
  assert.equal((await go([A, B])).bugs.length, 1); assert.equal(looks, 1);
  assert.equal((await go([A, 'The menu link Contact opens an empty page.'])).bugs.length, 2); assert.equal(looks, 2);
});

test('both testers can double-click, and the stops hold for it', async () => {
  const p = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  const text = () => p.locator('#o').innerText();
  await p.goto(base + '/double');
  const c = await p.evaluate(listControls), n = (x) => c.find((k) => k.name === x).n;
  const r = await act(p, { do: 'double_click', n: n('Double-click me') }, c, STYLES[0], { startUrl: base });
  assert.ok(r.ok); assert.match(await text(), /double click worked/);
  const no = await act(p, { do: 'double_click', n: n('Delete all') }, c, STYLES[0], { startUrl: base, refuse: async (x) => (/delete/i.test(x) ? 'Leave it alone.' : '') });
  assert.ok(no.refused); assert.match(await text(), /double click worked/);
  // By position (second tester), and by name through the position (first tester).
  await p.goto(base + '/double');
  const at = await placeOf(p, 'Double-click me'); assert.ok(at, 'found although it was below the screen');
  const byPos = await act(p, { do: 'double_click', ...at }, [], STYLES[0], { startUrl: base });
  assert.match(byPos.said, /^Double-clicked at/); assert.match(await text(), /double click worked/);
  await p.goto(base + '/double');
  const at2 = await placeOf(p, 'Double-click me');
  await clickAt(p, await lookAt(p, at2.x, at2.y)); assert.equal(await text(), '', 'a normal click is still one click');
  await clickAt(p, await lookAt(p, at2.x, at2.y), { double: true }); assert.match(await text(), /double click worked/);
  assert.equal(await placeOf(p, 'Not there at all'), null);
  await p.close();
});

test('a button called "Check All" is no order to check everything', () => {
  const ok = (s) => assessScenario(s).ok;
  assert.ok(ok('A visitor presses Check All and all three checkboxes are ticked. Then the visitor presses Uncheck All and all three are empty.'));
  assert.ok(ok('Press Select All, then Check All in the list'));
  assert.ok(ok('Click every button and verify that no error appears'));
  for (const s of ['Click every button', 'click on every button in the app', 'test everything in my app please', 'try all the buttons and pages']) assert.ok(!ok(s), s);
});

test('a site is looked up again before it counts as not there', async () => {
  let n = 0; const waits = [1, 1];
  assert.equal((await lookupHost('x', { waits, lookup: async () => { if (++n < 3) throw new Error('EAI_AGAIN'); return [{ address: '1.1.1.1' }]; } })).length, 1);
  n = 0; assert.deepEqual(await lookupHost('x', { waits, lookup: async () => { n++; throw new Error('ENOTFOUND'); } }), []); assert.equal(n, 3);
});

test('two apps on one address are two apps', () => {
  const src = fs.readFileSync(new URL('../first-run.html', import.meta.url), 'utf8').match(/function sameAppPath\([\s\S]*?\n\}/)[0];
  const same = new Function(src + '; return sameAppPath;')();
  assert.ok(!same('https://a.github.io/BasicCalculator.html', 'https://a.github.io/random-number.html'));
  assert.ok(!same('https://a.github.io/one/', 'a.github.io/two/'));
  assert.ok(same('https://a.github.io/one/', 'https://a.github.io/one/page.html'));
  assert.ok(same('https://shop.com/', 'https://shop.com/pricing'));
  assert.ok(same('https://app.com/dashboard', 'app.com'));
});
