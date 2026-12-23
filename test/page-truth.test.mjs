// Getting stuck: built from the 2026-12-22 20-app benchmark.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { withinReachInPage, pageStateInPage, boxHolds, confirmTyped, wantsEnterInPage, goingInCircles, sameValue } from '../lib/page-truth.js';

let browser, page;
before(async () => { browser = await chromium.launch(); page = await browser.newPage(); });
after(() => browser?.close());

const MENU = `<style>.m{display:none}.open .m{display:block}</style><p id=o>$10</p><form><div>
<button type=button id=t>$ Currency</button><ul class=m><li><button type=button name=EUR>€ Euro</button></li></ul></div></form>
<script>t.onclick=()=>t.parentNode.classList.toggle('open')</script>`;

test('an open menu entry is within reach, a closed one is not (Euro)', async () => {
  await page.setContent(MENU);
  assert.equal(await page.evaluate(withinReachInPage, '€ Euro'), false);
  await page.click('#t');
  assert.equal(await page.evaluate(withinReachInPage, '€ Euro'), true);
});

test('a control under a popup is not within reach', async () => {
  await page.setContent('<button>Buy</button><div style="position:fixed;inset:0;background:#fff">popup</div>');
  assert.equal(await page.evaluate(withinReachInPage, 'Buy'), false);
});

test('small changes count as changes, no change does not', async () => {
  await page.setContent('<p id=q>1</p><input id=i><button id=b>x</button>');
  const a = await page.evaluate(pageStateInPage);
  assert.equal(await page.evaluate(pageStateInPage), a);
  await page.evaluate(() => { q.textContent = '2'; });
  const b = await page.evaluate(pageStateInPage);
  assert.notEqual(b, a);
  await page.evaluate(() => { i.value = 'z'; });
  assert.notEqual(await page.evaluate(pageStateInPage), b);
});

test('the box is asked what it holds (cleared box, UI Testing Playground)', async () => {
  await page.setContent('<label for=n>Button name</label><input id=n>');
  assert.equal(await boxHolds(page, 'Button name', 'Go'), false);
  await page.fill('#n', 'Go');
  assert.equal(await boxHolds(page, 'Button name', 'Go'), true);
  assert.equal(await boxHolds(page, 'Something else', 'Go'), null);
  assert.ok(sameValue('600 123 456', '600123456'));
  assert.ok(!sameValue('', '600'));
});

test('a value the page throws away is typed again, then reported', async () => {
  await page.setContent('<input id=n>');
  await page.fill('#n', 'Maria');
  assert.equal(await confirmTyped(page, 'Maria'), '');
  await page.setContent('<input id=n oninput="if(!window.k){window.k=1;setTimeout(()=>this.value=\'\',20)}">');
  await page.fill('#n', 'Maria');
  assert.equal(await confirmTyped(page, 'Maria'), '');
  assert.equal(await page.inputValue('#n'), 'Maria');
  await page.setContent('<input id=n oninput="this.value=\'\'">');
  await page.fill('#n', 'Maria');
  assert.match(await confirmTyped(page, 'Maria'), /now holds ""/);
});

test('Enter only in a box without a button beside it', async () => {
  const ask = async (html) => { await page.setContent(html); await page.focus('input'); return page.evaluate(wantsEnterInPage); };
  assert.equal(await ask('<form><div><input id=newButtonName><button type=button>Button</button></div></form>'), false);
  assert.equal(await ask('<div><div><input name=x></div><div><button>Go</button></div></div>'), false);
  assert.equal(await ask('<section><header><input placeholder="What needs to be done?"></header><ul><li><button>x</button></li></ul></section>'), true);
  assert.equal(await ask('<div><div><input name=tag></div></div>'), true);
  assert.equal(await ask('<div><input placeholder="Search"></div>'), false);
});

const S = (...x) => x.map((s) => { const [sig, state] = s.split('/'); return { sig, state }; });
test('going in circles is noticed, real progress is not', () => {
  assert.deepEqual(goingInCircles(S('a/1', 'b/2', 'a/1', 'b/2', 'a/1', 'b/2')), ['a', 'b']);
  assert.ok(goingInCircles(S('a/1', 'a/1', 'a/1')));
  assert.equal(goingInCircles(S('plus/1', 'plus/2', 'plus/3')), null, 'quantity 1, 2, 3');
  assert.equal(goingInCircles(S('a/1', 'b/2', 'a/1', 'b/2')), null, 'two rounds only');
  assert.equal(goingInCircles(S('add/1', 'back/2', 'add/3', 'back/4', 'add/5', 'back/6')), null);
});
