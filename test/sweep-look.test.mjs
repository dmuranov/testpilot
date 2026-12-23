import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { lookInPage, chosenInPage, watchEscape } from '../lib/sweep-look.js';

let browser, page;
before(async () => { browser = await chromium.launch(); page = await browser.newPage(); });
after(() => browser?.close());
const changes = async (html, click) => {
  await page.setContent(html);
  const a = await page.evaluate(lookInPage);
  assert.equal(await page.evaluate(lookInPage), a, 'stands still by itself');
  await page.click(click);
  return (await page.evaluate(lookInPage)) !== a;
};

test('a cart counter, a panel sliding in and a colour mode are seen; a dead button is not', async () => {
  assert.equal(await changes('<b id=n>0</b> Basket <button onclick="n.textContent=+n.textContent+1">Add</button>', 'button'), true);
  assert.equal(await changes('<nav id=p style="position:fixed;left:-300px;width:200px"><a href="#">Bigger text</a></nav><button onclick="p.style.left=0">Tools</button>', 'button'), true);
  assert.equal(await changes('<button onclick="document.body.className=\'gray\'">Grayscale</button>', 'button'), true);
  assert.equal(await changes('<button>Nothing</button>', 'button'), false);
});

test('an option that is chosen already is recognised', async () => {
  await page.setContent('<label id=a><input type=radio name=r checked>Premium</label><label id=b><input type=radio name=r>Normal</label><input type=radio id=c name=q checked><button id=d>x</button>');
  const got = {};
  for (const id of ['a', 'b', 'c', 'd']) got[id] = await page.locator('#' + id).evaluate(chosenInPage);
  assert.deepEqual(got, { a: true, b: false, c: true, d: false });
});

test('an error at our own Escape is ours, a later one is not', async () => {
  const p = await browser.newPage(); const ours = watchEscape(p, 300); const seen = [];
  p.on('pageerror', () => seen.push(ours()));
  await p.setContent('<button onclick="boom()">x</button><script>addEventListener("keyup",()=>boom())</script>');
  await p.keyboard.press('Escape'); await p.waitForTimeout(500);
  await p.click('button'); await p.waitForTimeout(100);
  assert.deepEqual(seen, [true, false]);
  await p.close();
});
