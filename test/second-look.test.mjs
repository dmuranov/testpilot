// "It works" needs a second tester who says so too (25 December 2026).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { chromium } from 'playwright';
import { investigate, settleRun, tryPrompt, oneTry, STYLES, MAX_SECOND_LOOKS } from '../lib/recheck.js';

const pass = (more = {}) => ({ status: 'completed', summary: { bugs: 0 }, findings: [], steps: [], bugs: [], goalCheck: { met: 'yes', proof: 'first proof', missing: '' }, ...more });
// Runs the real loop with the given answers of the second tester.
const settle = async (r, verdicts) => {
  let n = 0; const asked = [];
  await settleRun({ result: r, investigate: async (claim, onTry, o) => {
    asked.push({ claim, ...o });
    return investigate({ ...o, claim, onTry, runTry: async () => ({ verdict: verdicts[n] ?? 'UNSURE', why: 'try ' + ++n, quote: '$62.00', log: [] }) });
  } });
  return { r, n, asked };
};

test('a pass that the second tester sees too stays a pass, after one look', async () => {
  const { r, n, asked } = await settle(pass(), ['WORKS']);
  assert.equal(n, 1); assert.equal(r.status, 'completed'); assert.equal(r.goalCheck.met, 'yes'); assert.equal(r.recheck.secondLook, true);
  assert.equal(asked[0].secondLook, true); assert.equal(asked[0].claim, '');
  assert.equal((await settle(pass({ status: 'completed_with_unverified' }), ['WORKS'])).r.status, 'completed');
});

test('a false "works" becomes a bug only when two tries agree', async () => {
  const { r, n } = await settle(pass(), ['BROKEN', 'BROKEN']);
  assert.equal(n, 2); assert.equal(r.status, 'completed_with_bugs'); assert.equal(r.bugs.length, 1); assert.equal(r.summary.bugs, 1);
  assert.match(r.analysis, /first tester said it works/); assert.equal(r.goalCheck, undefined);
  const one = await settle(pass(), ['BROKEN', 'WORKS', 'WORKS']);
  assert.equal(one.r.status, 'completed'); assert.equal(one.r.bugs.length, 0, 'one doubt is not a bug');
});

test('nobody can confirm it: unsure, after three tries and not five', async () => {
  const { r, n } = await settle(pass(), []);
  assert.equal(n, MAX_SECOND_LOOKS); assert.equal(r.status, 'incomplete'); assert.equal(r.bugs.length, 0); assert.equal(r.summary.unsure.firstSaidWorks, true);
  const crash = pass(); await settleRun({ result: crash, investigate: async () => { throw new Error('no credit'); } });
  assert.equal(crash.status, 'incomplete'); assert.match(crash.summary.unsure.what, /second tester could not confirm/);
});

test('what was done differently is not lost', async () => {
  const { r } = await settle(pass({ goalCheck: { met: 'yes', proof: 'x', missing: '', differs: 'I used another date.' } }), ['WORKS']);
  assert.equal(r.goalCheck.differs, 'I used another date.');
});

test('the second tester is told to be strict, not to look for other faults, and that things may be left over', () => {
  const p = tryPrompt({ scenario: 'x', secondLook: true, style: STYLES[0] });
  assert.match(p, /SAYS IT WORKS/); assert.match(p, /not for other faults/); assert.match(p, /can still be there/); assert.match(p, /only once/);
  assert.doesNotMatch(tryPrompt({ scenario: 'x', claim: '', style: STYLES[0] }), /SAYS IT WORKS|can still be there/);
});

let browser, server, base;
before(async () => {
  const shoes = [33, 52, 110, 140, 170, 200, 62, 180].map((p, i) => `<p style="height:260px">Shoe ${i + 1} $${p}.00</p>`).join('');
  server = http.createServer((q, s) => { s.setHeader('content-type', 'text/html'); s.end(`<h1>Shoes</h1><select><option>Popular<option>Price: low to high</select>${shoes}`); });
  await new Promise((k) => server.listen(0, '127.0.0.1', k)); base = `http://127.0.0.1:${server.address().port}/`; browser = await chromium.launch();
});
after(async () => { await browser.close(); server.close(); });

test('in a real page: the fault far below the first screen can be read and quoted', async () => {
  const said = [], plan = [{ do: 'read', text: '$200.00' }, { do: 'finish', verdict: 'BROKEN', quote: '$200.00 | $62.00', why: 'After $200 comes $62.' }];
  const t = await oneTry({ browser, startUrl: base, scenario: 'Sort by price', secondLook: true, style: STYLES[0], ask: async (sys, c) => { said.push(sys + c.at(-1).text); return JSON.stringify(plan[said.length - 1] || plan[1]); } });
  assert.equal(t.verdict, 'BROKEN'); assert.match(said[0], /SAYS IT WORKS/); assert.match(said[1], /\$62\.00/);
});

// 2026-12-25, a bookshop whose "Add to cart" did nothing: five tries, up to 17 presses each, "unsure".
test('a dead button: after three presses the tester is told to decide; a living one is left in peace', async () => {
  const serve = http.createServer((q, s) => { s.setHeader('content-type', 'text/html'); s.end('<a>Cart 0</a> <button>Add to cart</button> <button onclick="this.nextElementSibling.textContent++">More</button><b>0</b><input aria-label=Name>'); });
  await new Promise((k) => serve.listen(0, '127.0.0.1', k));
  const go = async (list) => {
    const said = []; let n = 0;
    const t = await oneTry({ browser, startUrl: `http://127.0.0.1:${serve.address().port}/`, scenario: 'x', secondLook: true, style: STYLES[0], ask: async (sys, c) => {
      const body = c.at(-1).text; said.push(body.match(/LAST ACTION: (.*)/)[1]);
      const what = list[n++]; if (typeof what === 'object') return JSON.stringify(what);
      return JSON.stringify({ do: 'click', n: +body.split('CONTROLS:')[1].match(new RegExp(`(\\d+)\\. \\w+ "${what}"`))[1] });
    } });
    return { t, said };
  };
  try {
    const dead = await go(['Add to cart', 'Add to cart', 'Add to cart', { do: 'finish', verdict: 'BROKEN', quote: 'Cart 0', why: 'Nothing is added.' }]);
    assert.doesNotMatch(dead.said[2], /Then decide/); assert.match(dead.said[3], /pressed "Add to cart" 3 times[\s\S]*Then decide/);
    assert.equal(dead.t.verdict, 'BROKEN');
    const done = { do: 'finish', verdict: 'UNSURE', quote: '', why: '' };
    assert.doesNotMatch((await go(['More', 'More', 'More', 'More', done])).said.join(), /Then decide/);
    assert.doesNotMatch((await go(['Name', 'Name', 'Name', done])).said.join(), /Then decide/, 'clicking a box is not a dead button');
  } finally { serve.close(); }
});
