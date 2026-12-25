// Built from the 2026-12-22 20-app benchmark (docs/2026-12-22-20-app-benchmark.md).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { chromium } from 'playwright';
import { wrongTotal, parseMoney } from '../lib/cart-math.js';
import { looksDown, checkSiteUp } from '../lib/site-down.js';
import { decide, settleTry, quoteIsReal, listControls, act, oneTry, investigate, settleRun, STYLES, newOrder } from '../lib/recheck.js';

// ── totals ───────────────────────────────────────────────────
test('money in both notations', () => {
  assert.equal(parseMoney('$1,234.50'), 1234.5);
  assert.equal(parseMoney('1.234,50 €'), 1234.5);
  assert.equal(parseMoney('45,00'), 45);
});

test('a total that does not add up is found (AcademyBugs)', () => {
  const w = wrongTotal('Cart Subtotal\t$45.00\nShipping\t$7.99\nGrand Total\t$152.99');
  assert.ok(w);
  assert.equal(w.expected, 52.99);
  assert.match(w.description, /152\.99/);
});

test('correct totals stay quiet', () => {
  for (const t of [
    'Sub-Total:\t$101.00\nEco Tax (-2.00):\t$2.00\nVAT (20%):\t$20.20\nTotal:\t$123.20',        // TutorialsNinja
    'Subtotal\n€96.66\nShipping\n€5.00\nTotal\n€101.66',
    'Subtotal 100,00 €\nDescuento -10,00 €\nTotal 90,00 €',
    'Subtotal $100.00\nDiscount $10.00\nShipping $5.00\nTotal $95.00',                           // discount without a minus
    'Subtotal €121.00\nIncl. VAT €21.00\nTotal €121.00',                                         // tax already inside
    'Item total: $29.99\nTax: $2.40\nTotal: $32.39',
    'Subtotal: 850.00\nTax: Calculated in next step\nTotal: 850.00',
  ]) assert.equal(wrongTotal(t), null, t);
});

test('nothing to judge stays quiet', () => {
  for (const t of ['', 'Total $10.00', 'Subtotal $45.00\nGrand Total $152.99', 'Apple 1.00\nPear 2.00\nTotal 9.00',
    'Subtotal $45.00\nShipping calculated at checkout\nTax $1.00\nTotal $60.00']) assert.equal(wrongTotal(t), null, t);
});

// ── site down ────────────────────────────────────────────────
test('error pages are recognised, normal pages are not', () => {
  assert.ok(looksDown({ status: 503, text: '' }));
  assert.ok(looksDown({ text: 'Application error\nAn error occurred in the application and your page could not be served.' }));
  assert.ok(looksDown({ text: '502 Bad Gateway\nnginx' }));
  assert.equal(looksDown({ status: 404, text: 'Not found' }), '');
  assert.equal(looksDown({ status: 503, text: 'Just a moment... checking your browser' }), '');
  assert.equal(looksDown({ text: 'How to fix a 502 Bad Gateway. ' + 'long article '.repeat(200) }), '');
});

// ── the decision ─────────────────────────────────────────────
const V = (...v) => v.map((verdict) => ({ verdict }));
test('when to stop trying', () => {
  assert.equal(decide([]), null);
  assert.equal(decide(V('WORKS')), 'WORKS');
  assert.equal(decide(V('BROKEN')), null, 'one BROKEN is never enough');
  assert.equal(decide(V('BROKEN', 'BROKEN')), 'BUG');
  assert.equal(decide(V('BROKEN', 'WORKS')), null);
  assert.equal(decide(V('BROKEN', 'WORKS', 'WORKS')), 'WORKS');
  assert.equal(decide(V('BROKEN', 'WORKS', 'BROKEN')), 'BUG');
  assert.equal(decide(V('UNSURE', 'UNSURE', 'BROKEN', 'UNSURE')), null);
  assert.equal(decide(V('UNSURE', 'UNSURE', 'BROKEN', 'UNSURE', 'UNSURE')), 'UNSURE');
  assert.equal(decide(V('DOWN')), 'DOWN');
});

test('a verdict needs words that are really on the page', () => {
  assert.ok(quoteIsReal('Total   $152.99', 'grand\ntotal $152.99'));
  assert.ok(quoteIsReal('$48.41 | $38.51', 'a $48.41 b $38.51'));
  assert.ok(!quoteIsReal('Thank you', 'nothing here'));
  assert.ok(!quoteIsReal('', 'x'));
  const page = { textNow: 'Total $152.99', textSeen: 'Total $152.99' };
  assert.equal(settleTry({ verdict: 'BROKEN', quote: '$152.99' }, page).verdict, 'BROKEN');
  assert.equal(settleTry({ verdict: 'BROKEN', quote: 'Error 12' }, page).verdict, 'UNSURE');
  assert.equal(settleTry({ verdict: 'BROKEN', quote: '$152.99' }, { ...page, lastActionFailed: true }).verdict, 'UNSURE');
  assert.equal(settleTry({ verdict: 'WORKS', quote: 'made up' }, page).verdict, 'UNSURE');
});

// ── the final word ───────────────────────────────────────────
const bugRun = () => ({ status: 'completed_with_bugs', summary: { bugs: 1 }, findings: [], steps: [], bugs: [{ cause: 'analysis_identified', category: 'app_bug', confidence: 'high', description: 'Balance did not go up' }] });
const outcome = (o, best = {}) => async () => ({ outcome: o, intermittent: false, best: { why: 'The balance goes up.', log: [], ...best }, tries: [{ verdict: 'x', log: [] }] });

test('a claimed bug that works on the second look is dropped (bank deposit, form submit)', async () => {
  const r = bugRun();
  await settleRun({ result: r, investigate: outcome('WORKS') });
  assert.equal(r.status, 'completed');
  assert.equal(r.bugs.length, 0);
  assert.match(r.analysis, /Result: pass/);
});

test('a claimed bug that is seen again stays, in the words of the second look (BlazeDemo)', async () => {
  const r = bugRun();
  await settleRun({ result: r, investigate: outcome('BUG', { why: 'Another flight is booked.', quote: 'United' }) });
  assert.equal(r.status, 'completed_with_bugs');
  assert.equal(r.bugs.length, 1);
  assert.equal(r.bugs[0].description, 'Another flight is booked.');
  assert.equal(r.bugs[0].confidence, 'high');
});

test('still unclear after the tries: unsure, no bug', async () => {
  const r = bugRun();
  await settleRun({ result: r, investigate: outcome('UNSURE') });
  assert.equal(r.status, 'incomplete');
  assert.equal(r.bugs.length, 0);
  assert.equal(r.summary.unsure.tries, 1);
  assert.match(r.analysis, /Unsure\. Please test this manually/);
});

test('a second look that crashes never leaves an unchecked bug behind', async () => {
  const r = bugRun();
  await settleRun({ result: r, investigate: async () => { throw new Error('no credit'); } });
  assert.equal(r.bugs.length, 0);
  assert.ok(r.summary.unsure);
});

test('a wrong sum and a missing login get no second look; a clean pass only when it is switched off', async () => {
  const never = async () => { throw new Error('should not run'); };
  const sum = { ...bugRun(), bugs: [{ proven: true, cause: 'total_mismatch', description: 'x' }] };
  assert.equal((await settleRun({ result: sum, investigate: never })).changed, false);
  assert.equal(sum.bugs.length, 1);
  assert.equal((await settleRun({ result: { status: 'completed', bugs: [], summary: {} }, investigate: never, checkWorks: false })).changed, false);
  assert.equal((await settleRun({ result: { status: 'blocked', bugs: [], summary: {}, agentSummary: 'BLOCKED: this test needs a login and none was given' }, investigate: never })).changed, false);
});

test('a down app ends the run', async () => {
  const r = await settleRun({ result: bugRun(), investigate: outcome('DOWN', { why: 'error 503' }) });
  assert.equal(r.down, 'error 503');
});

// ── on real pages ────────────────────────────────────────────
let browser, server, base;
const PAGES = {
  '/': '<h1>Shop</h1><a href="/cart">Cart</a>',
  '/form': '<form onsubmit="event.preventDefault();document.getElementById(\'o\').textContent=\'You submitted the form \'+n.value"><label>Name <input id="n"></label><button>Submit</button></form><p id="o"></p>',
  '/dead': '<h1>Save page</h1><button onclick="document.getElementById(\'o\').textContent=\'Could not save\'">Save</button><p id="o"></p>',
  '/shop': '<style>.b{cursor:pointer}</style><div class="card"><h4>Chocolate Cups</h4><a class="b" onmousedown="" id="add">Add to Basket</a></div><div class="card b"><h4>Bon Bons</h4><a class="b">Add to Basket</a></div><a name="top">Plain anchor</a><p id="o"></p><script>document.getElementById("add").addEventListener("click",()=>{document.getElementById("o").textContent="1 in basket"})</script>',
  '/covered': '<button style="position:absolute;top:20px;left:20px">Pay</button><div style="position:fixed;inset:0;background:#fff8">banner</div>',
};
before(async () => {
  server = http.createServer((q, s) => {
    if (q.url === '/down') { s.writeHead(503); return s.end('Application error'); }
    s.setHeader('content-type', 'text/html'); s.end(PAGES[q.url] || '');
  }).listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch();
});
after(async () => { await browser?.close(); server?.close(); });

test('checkSiteUp: up, down, and not reachable', async () => {
  const c = await browser.newContext();
  assert.equal(await checkSiteUp(c, base + '/', { waitMs: 10 }), null);
  assert.ok((await checkSiteUp(c, base + '/down', { waitMs: 10 })).reason);
  const gone = http.createServer().listen(0);
  await new Promise((r) => gone.once('listening', r));
  const { port } = gone.address();
  await new Promise((r) => gone.close(r));
  assert.ok((await checkSiteUp(c, `http://127.0.0.1:${port}/`, { waitMs: 10 })).reason);
  await c.close();
});

// A scripted tester: picks controls by name, then finishes with a verdict.
const script = (moves) => { let i = 0; return async (_s, content) => {
  const m = moves[Math.min(i++, moves.length - 1)];
  const text = content[content.length - 1].text;
  const n = m.on && Number((text.match(new RegExp(`(\\d+)\\. \\w+ "${m.on}"`)) || [])[1]);
  return JSON.stringify({ ...m, ...(n ? { n } : {}) });
}; };
const base1 = (path, moves) => ({ browser, startUrl: base + path, scenario: 'x', claim: '', ask: script(moves) });

test('a form that works is called working, with mouse and with keyboard', async () => {
  for (const style of [STYLES[0], STYLES[1]]) {
    const t = await oneTry({ ...base1('/form', [{ do: 'type', on: 'Name', text: 'Maria' }, { do: 'click', on: 'Submit' }, { do: 'finish', verdict: 'WORKS', quote: 'You submitted the form Maria', why: 'ok' }]), style });
    assert.equal(t.verdict, 'WORKS', JSON.stringify(t));
  }
});

test('a real fault is confirmed after two tries', async () => {
  const r = await investigate({ browser, startUrl: base + '/dead', scenario: 'save', claim: 'save fails',
    ask: async (_s, content) => /Could not save/.test(content[content.length - 1].text)
      ? '{"do":"finish","verdict":"BROKEN","quote":"Could not save","why":"Saving shows an error."}' : '{"do":"click","n":1}' });
  assert.equal(r.outcome, 'BUG');
  assert.equal(r.tries.length, 2);
  assert.notEqual(r.tries[0].style, r.tries[1].style);
});

test('a button built as a link without an address can be used (Sweet Shop)', async () => {
  for (const style of [STYLES[0], STYLES[1]]) {
    const c = await browser.newContext(); const page = await c.newPage();
    await page.goto(base + '/shop');
    const controls = await page.evaluate(listControls);
    const add = controls.filter((x) => x.name === 'Add to Basket');
    assert.equal(add[0]?.on, 'Chocolate Cups', JSON.stringify(controls));
    assert.equal(add.length, 2, 'also inside a card that is clickable itself');
    assert.ok(!controls.some((x) => x.name === 'Plain anchor'), 'a bare anchor is not a button');
    assert.ok((await act(page, { do: 'click', n: add[0].n }, controls, style, { startUrl: base })).ok);
    assert.equal(await page.textContent('#o'), '1 in basket');
    await c.close();
  }
});

test('a covered button is reported as covered, never as an app fault', async () => {
  const c = await browser.newContext(); const page = await c.newPage();
  await page.goto(base + '/covered');
  const controls = await page.evaluate(listControls);
  const r = await act(page, { do: 'click', n: 1 }, controls, {}, { startUrl: base });
  assert.equal(r.ok, false);
  assert.match(r.said, /on top of it/);
  await c.close();
});

test('guards hold: a refused control is not clicked, and other sites stay closed', async () => {
  const c = await browser.newContext(); const page = await c.newPage();
  await page.goto(base + '/dead');
  const controls = await page.evaluate(listControls);
  const r = await act(page, { do: 'click', n: 1 }, controls, {}, { startUrl: base, refuse: async () => 'no' });
  assert.equal(r.refused, true);
  assert.equal(await page.textContent('#o'), '');
  assert.equal((await act(page, { do: 'goto', text: 'https://example.com' }, controls, {}, { startUrl: base })).ok, false);
  await c.close();
});

test('a try that keeps asking for a forbidden button ends early', async () => {
  let asked = 0;
  const t = await oneTry({ browser, startUrl: base + '/dead', scenario: 'x', claim: '', style: STYLES[0], refuse: async () => 'no', ask: async () => { asked++; return '{"do":"click","n":1}'; } });
  assert.equal(t.verdict, 'UNSURE');
  assert.equal(asked, 3);
});

test('a sorted list is shown in its new order; another page or a small change is not (ATID Store)', () => {
  const list = (o) => ['Shop', 'Men', ...o.flatMap((n) => [n, n.length + '.00'])].join('\n');
  assert.match(newOrder(list(['Shoes', 'Hat', 'Trousers']), list(['Hat', 'Shoes', 'Trousers'])), /^Hat \| 3\.00 \| Shoes/);
  assert.equal(newOrder(list(['Shoes', 'Hat', 'Trousers']), list(['Shoes', 'Hat', 'Trousers'])), '');
  assert.equal(newOrder(list(['Shoes', 'Hat', 'Trousers']), 'Cart\nEmpty\nMen\nShop\nBuy\nPay\nBack'), '');
  assert.equal(newOrder('', list(['Shoes', 'Hat', 'Trousers'])), '');
});

test('the tester is told when it is at the end of the page', async () => {
  const c = await browser.newContext(); const page = await c.newPage();
  await page.setContent('<div style="height:1200px">x</div>');
  const down = () => act(page, { do: 'scroll', text: 'down' }, [], {}, { startUrl: base });
  assert.match((await down()).said, /to the bottom/);
  assert.match((await down()).said, /already at the bottom/);
  assert.equal((await act(page, { do: 'scroll', text: 'up' }, [], {}, { startUrl: base })).said, 'Scrolled.');
  await c.close();
});

test('the X beside an empty box can be used, an icon without a name elsewhere stays out (Kanban)', async () => {
  const c = await browser.newContext(); const page = await c.newPage();
  const x = '<div style="cursor:pointer;width:20px;height:20px"><svg width="15" height="15"></svg></div>';
  await page.setContent(`<div><div><input placeholder="First" value="Find it"></div>${x}</div><div><div><input placeholder="Second"></div>${x}</div><section><p>Order 12</p>${x}</section>`);
  const names = (await page.evaluate(listControls)).map((k) => k.name);
  assert.deepEqual(names.filter((n) => /icon/.test(n)), ['icon beside the empty box Second']);
  await c.close();
});
