// The faults of the 20 new apps, 24 December 2026 (docs/2026-12-24-20-new-apps.md).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import { chromium } from 'playwright';
import { decide, investigate, oneTry, settleRun, sameProblem, claimHasProof, quotedWords, STYLES, act, listControls, wordsInPage } from '../lib/recheck.js';
import { HOW_TO_JUDGE } from '../lib/tester-guide.js';
import { placeOf, lookAt, clickAt, typeHere } from '../lib/by-sight.js';
import { assessScenario } from '../lib/scenario-words.js';
import { framesText, readAround, inFrames } from '../lib/deep-look.js';
import { ticksInPage } from '../lib/page-truth.js';
import { lookupHost } from '../routes/ssrf.js';

// The number game, build 4: the hints are swapped, the answer happens to be 12.
const GAME = `<h1>The number game</h1><label>Guess <input id=g></label><button onclick="const v=+g.value;o.textContent=v===12?'Correct, it took 2 turns!':v+(v<12?': Too high!':': Too low!')">Submit</button><p id=o></p>`;
const DOUBLE = `<h1>Practice</h1><p id=t style="margin-top:1200px">Text</p><button ondblclick="o.textContent='Your double click worked!'">Double-click me</button><button ondblclick="o.textContent='deleted'">Delete all</button><p id=o></p>`;
const TICKS = `<h1>Boxes</h1><label><input type=checkbox> One</label><label><input type=checkbox checked> Two</label><button onclick="document.querySelectorAll('input').forEach(e=>e.checked=true)">Check All</button><button onclick="document.querySelectorAll('input').forEach(e=>e.checked=false)">Uncheck All</button><button>Dead</button>`;
const GRID = `<input id=q placeholder=Search oninput="for(const r of document.querySelectorAll('li'))r.hidden=!r.textContent.toLowerCase().includes(this.value.toLowerCase())"><ul><li>Chuck Norris Infinity</li><li>Jet Li 8000</li></ul><button>Delete row</button><input type=password placeholder=Secret>`;
const FRAME = '<h1 style="margin:0;height:100px">Demo</h1><div style="padding-left:300px"><iframe src="/mid" style="width:600px;height:400px;border:5px solid"></iframe></div>';
const LONG = '<h1>Amounts</h1><div style="height:60px;overflow:auto">' + [28, 23, 48, 18, 32, 46, 37, 31, 33].map((n) => '<p>Person ' + n + '</p>').join('') + '</div><p>Total 296</p>';
let browser, server, base;
before(async () => {
  server = http.createServer((q, s) => { s.setHeader('content-type', 'text/html'); s.end(q.url === '/double' ? DOUBLE : ({ '/ticks': TICKS, '/frame': FRAME, '/mid': '<iframe src="/grid" style="width:560px;height:360px"></iframe>', '/grid': GRID, '/long': LONG })[q.url] || GAME); }).listen(0);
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

test('words of the disputed moment are accepted as proof at once', async () => {
  // The whole claim of the live run, 2026-12-25: three right tries were not accepted.
  const s = script([...PLAY, { do: 'finish', verdict: 'BROKEN', quote: '2: Too high!', why: 'x' }]);
  const r = await tryIt(s, { claim: 'Agent guessed 2 and submitted. App returned hint "Too high" when the scenario stated "2 is not called too high."' });
  assert.equal(r.verdict, 'BROKEN'); assert.equal(s.told.length, 5, 'not sent back');
  const other = await tryIt(script([...PLAY, { do: 'finish', verdict: 'BROKEN', quote: '2: Too high!', why: 'x' }]), { claim: 'The page shows no result.' });
  assert.equal(other.verdict, 'UNSURE', 'words that are gone and not what the claim is about still do not count');
});

test('a tick is a change, for both testers; a dead button still changes nothing', async () => {
  const p = await browser.newPage(); await p.goto(base + '/ticks');
  const state = () => p.evaluate(ticksInPage), click = (n) => p.getByRole('button', { name: n, exact: true }).click();
  const a = await state(); await click('Dead'); assert.equal(await state(), a);
  await click('Check All'); const b = await state(); assert.notEqual(b, a);
  await click('Uncheck All'); assert.notEqual(await state(), b); await p.close();
  const s = script([{ do: 'click', n: 3 }, { do: 'click', n: 4 }, { do: 'finish', verdict: 'WORKS', quote: '"One" is now [checked]', why: 'x' }]);
  const r = await tryIt(s, { startUrl: base + '/ticks', claim: '' });
  assert.match(s.told[1], /NEW TEXT: "One" is now \[checked\]/); assert.match(s.told[2], /"One" is now \[not checked\], "Two" is now \[not checked\]/);
  assert.equal(r.verdict, 'WORKS', 'a tick that was seen is proof');
});

test('a box inside a frame inside a frame can be clicked, typed in and read', async () => {
  const p = await browser.newPage({ viewport: { width: 1280, height: 800 } }); await p.goto(base + '/frame'); await p.waitForTimeout(300);
  const grid = p.frames().find((f) => f.url().endsWith('/grid'));
  const mid = async (sel) => { const b = await grid.locator(sel).boundingBox(); return [b.x + b.width / 2, b.y + b.height / 2]; };
  const box = await lookAt(p, ...await mid('#q'));
  assert.equal(box.name, 'Search'); assert.ok(box.field && box.inFrame);
  assert.equal((await lookAt(p, ...await mid('button'))).name, 'Delete row', 'the stops see its real name');
  await clickAt(p, box); assert.match((await typeHere(p, 'jet')).said, /now holds "jet"/);
  const t = await framesText(p); assert.match(t, /Jet Li 8000/); assert.doesNotMatch(t, /Chuck/);
  await clickAt(p, await lookAt(p, ...await mid('[type=password]'))); assert.ok((await typeHere(p, 'x')).refused, 'never a password');
  await p.close();
});

test('read gives rows that are scrolled out of sight; a list of its own can be scrolled', async () => {
  const p = await browser.newPage({ viewport: { width: 1280, height: 800 } }); await p.goto(base + '/long');
  const r = await readAround(p, 'total 296'); assert.ok(r.ok);
  assert.equal([...r.said.matchAll(/Person (\d+)/g)].reduce((s, m) => s + +m[1], 0), 296);
  assert.ok(!(await readAround(p, 'not there')).ok);
  const b = await p.locator('div').boundingBox();
  const s = await act(p, { do: 'scroll', text: 'down', x: b.x + 20, y: b.y + 20 }, [], STYLES[0], { startUrl: base }); assert.ok(s.ok);
  assert.ok(await p.locator('div').evaluate((e) => e.scrollTop) > 50); await p.close();
});

test('one fault quoted in two pieces is still one fault', () => {
  const A = "The validation_message field shows 'Invalid Value' after entering 8 characters 'abcdefgh' and clicking Check Input. The page should show \"Invalid Value\", but it does not.";
  const B = 'validation_message field content for 8-character input \'abcdefgh\'. The page should show "Valid Value", but it does not.';
  assert.ok(sameProblem(B, A, { quote: 'abcdefgh | Valid Value' }));
  assert.ok(!sameProblem('The Clear button leaves the text abcdefgh', A, { quote: 'abcdefgh | Valid Value' }), 'another fault stays');
});

test('what a box inside a frame holds counts as seen; a password never does', async () => {
  const p = await browser.newPage(); await p.goto(base + '/frame'); await p.waitForTimeout(300);
  const f = p.frames().find((x) => x.url().endsWith('/grid'));
  await f.locator('#q').fill('$30.00'); await f.locator('[type=password]').fill('geheim7');
  const t = await framesText(p); assert.match(t, /\$30\.00/); assert.doesNotMatch(t, /geheim7/);
  const w = await inFrames(p, wordsInPage); assert.match(w, /\$30\.00/); assert.doesNotMatch(w, /geheim7/);
  await p.close();
});

test('the testers are told to try what should not be possible', () => {
  assert.match(HOW_TO_JUDGE, /can NOT be done/); assert.match(HOW_TO_JUDGE, /How a button looks is not proof/);
});
